// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pacer spreads RTP packets over time so that no burst leaves the PC.
//
// Why it exists (a measurement on a real path): a path that holds
// about 13 packets lost 35% of a 20-packet burst and 0.3% of the same rate
// sent evenly. A video frame is a burst, a key frame a large one.
//
// The rule here: a token bucket filled at Rate, and never more than Burst
// packets handed out per Tick of elapsed time. Retransmissions go first, but
// take at most every second place while new packets wait.
// The core (Step) is a pure function of the clock it is given, so the tests
// drive it with a made-up clock; Run drives it with a real ticker.
package pacer

import (
	"sync"
	"time"

	"github.com/pion/rtp"
)

const (
	Tick = 5 * time.Millisecond
	// MinRate keeps a very low target from stalling the queue for seconds.
	MinRate = 300_000
	// maxCatchUp: a late timer (Windows' default timer is 15.6 ms) may hand
	// out at most this many Ticks' worth at once.
	maxCatchUp = 3
)

type item struct {
	p    *rtp.Packet
	size int
	at   time.Time
	rtx  bool
}

// Stats are counters since the start.
type Stats struct {
	Sent, SentRTX     uint64
	Bytes             uint64
	MaxQueuePackets   int
	MaxQueueDelayMs   int64
	MaxStepGapMs      int64 // the longest time between two Steps: timer quality
	MaxPacketsOneStep int
	DroppedRTX        uint64 // retransmissions refused because the queue was long
}

type Pacer struct {
	mu     sync.Mutex
	rate   int // bits per second
	burst  int // packets per Tick
	tokens float64
	last   time.Time
	q      []item
	rtx    []item
	st     Stats
	// lastRTX: the packet handed out last was a retransmission
	lastRTX bool
}

// New: rate in bits/s, burst in packets per 5 ms.
func New(rateBps, burst int) *Pacer {
	if burst < 1 {
		burst = 1
	}
	p := &Pacer{burst: burst}
	p.SetRate(rateBps)
	return p
}

func (p *Pacer) SetRate(bps int) {
	if bps < MinRate {
		bps = MinRate
	}
	p.mu.Lock()
	p.rate = bps
	p.mu.Unlock()
}

func (p *Pacer) Rate() int { p.mu.Lock(); defer p.mu.Unlock(); return p.rate }

// Push queues the packets of one frame, in order.
func (p *Pacer) Push(pkts []*rtp.Packet, now time.Time) {
	p.mu.Lock()
	for _, k := range pkts {
		p.q = append(p.q, item{p: k, size: k.MarshalSize(), at: now})
	}
	if n := len(p.q) + len(p.rtx); n > p.st.MaxQueuePackets {
		p.st.MaxQueuePackets = n
	}
	p.mu.Unlock()
}

// PushRTX queues one retransmission in front of everything that is new.
// It is refused when 256 retransmissions already wait: a receiver asking for
// everything must not push fresh frames out for ever.
func (p *Pacer) PushRTX(k *rtp.Packet, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.rtx) >= 256 {
		p.st.DroppedRTX++
		return false
	}
	// Each once: a packet asked for again while it still waits is not queued twice. In order within one request,
	// but behind what waits already: what is asked for again may be on its way, and what was never sent goes first.
	for i := range p.rtx {
		if p.rtx[i].p.SequenceNumber == k.SequenceNumber {
			return true
		}
	}
	i := len(p.rtx)
	for i > 0 && p.rtx[i-1].at.Equal(now) && int16(k.SequenceNumber-p.rtx[i-1].p.SequenceNumber) < 0 {
		i--
	}
	p.rtx = append(p.rtx, item{})
	copy(p.rtx[i+1:], p.rtx[i:])
	p.rtx[i] = item{p: k, size: k.MarshalSize(), at: now, rtx: true}
	return true
}

// Backlog says how much waits and how old the oldest new packet is.
func (p *Pacer) Backlog(now time.Time) (packets int, oldest time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.q) > 0 {
		oldest = now.Sub(p.q[0].at)
	}
	return len(p.q) + len(p.rtx), oldest
}

func (p *Pacer) Stats() Stats { p.mu.Lock(); defer p.mu.Unlock(); return p.st }

// Step returns the packets that may leave at time now.
func (p *Pacer) Step(now time.Time) []*rtp.Packet {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last.IsZero() {
		p.last = now.Add(-Tick)
	}
	el := now.Sub(p.last)
	if el <= 0 {
		return nil
	}
	p.last = now
	if ms := el.Milliseconds(); ms > p.st.MaxStepGapMs {
		p.st.MaxStepGapMs = ms
	}
	ticks := float64(el) / float64(Tick)
	if ticks > maxCatchUp {
		ticks = maxCatchUp
	}
	// tokens are bytes. An idle bucket holds at most what Burst packets of
	// full size need, so a frame that arrives after a pause is still spread.
	p.tokens += float64(p.rate) / 8 * el.Seconds()
	capBytes := float64(p.burst*1200) * ticks
	if p.tokens > capBytes {
		p.tokens = capBytes
	}
	maxPk := int(float64(p.burst)*ticks + 0.5)
	if maxPk < 1 {
		maxPk = 1
	}
	var out []*rtp.Packet
	for len(out) < maxPk && p.tokens > 0 {
		var it item
		// A retransmission goes before what is new, but never two in a row
		// while new packets wait: a receiver that asks for everything again
		// (a line that is too slow, not a lossy one) would otherwise hold
		// every new frame back for seconds. New packets keep half the line.
		switch {
		case len(p.rtx) > 0 && (!p.lastRTX || len(p.q) == 0):
			it, p.rtx = p.rtx[0], p.rtx[1:]
		case len(p.q) > 0:
			it, p.q = p.q[0], p.q[1:]
		default:
			return p.done(out, now)
		}
		p.lastRTX = it.rtx
		p.tokens -= float64(it.size)
		out = append(out, it.p)
		p.st.Sent++
		p.st.Bytes += uint64(it.size)
		if it.rtx {
			p.st.SentRTX++
		}
		if d := now.Sub(it.at).Milliseconds(); d > p.st.MaxQueueDelayMs {
			p.st.MaxQueueDelayMs = d
		}
	}
	return p.done(out, now)
}

func (p *Pacer) done(out []*rtp.Packet, _ time.Time) []*rtp.Packet {
	if len(out) > p.st.MaxPacketsOneStep {
		p.st.MaxPacketsOneStep = len(out)
	}
	return out
}

// Run calls send for every packet as its time comes, until stop is closed.
func (p *Pacer) Run(stop <-chan struct{}, send func(*rtp.Packet)) {
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			for _, k := range p.Step(now) {
				send(k)
			}
		}
	}
}
