// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pacer

import (
	"testing"
	"time"

	"github.com/pion/rtp"
)

func pk(seq uint16, size int) *rtp.Packet {
	return &rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: seq}, Payload: make([]byte, size-12)}
}

// drive runs the pacer on a made-up clock and returns, per 5 ms step, how
// many packets left.
func drive(p *Pacer, start time.Time, steps int, each func(i int, now time.Time)) (perStep []int, order []uint16) {
	now := start
	for i := 0; i < steps; i++ {
		now = now.Add(Tick)
		if each != nil {
			each(i, now)
		}
		out := p.Step(now)
		perStep = append(perStep, len(out))
		for _, k := range out {
			order = append(order, k.SequenceNumber)
		}
	}
	return
}

func TestAKeyFrameIsSpreadNotBurst(t *testing.T) {
	// 2 Mbit/s, 3 packets per 5 ms. A 40-packet key frame of 1200-byte
	// packets is 48 kB = 192 ms of the rate. It must not leave faster.
	p := New(2_000_000, 3)
	t0 := time.Unix(1000, 0)
	var pkts []*rtp.Packet
	for i := 0; i < 40; i++ {
		pkts = append(pkts, pk(uint16(i), 1200))
	}
	p.Step(t0) // the clock starts
	p.Push(pkts, t0)
	per, order := drive(p, t0, 100, nil)
	sent, last := 0, 0
	for i, n := range per {
		if n > 3 {
			t.Fatalf("step %d sent %d packets, burst is 3", i, n)
		}
		sent += n
		if n > 0 {
			last = i
		}
	}
	if sent != 40 {
		t.Fatalf("sent %d of 40", sent)
	}
	for i, s := range order {
		if int(s) != i {
			t.Fatalf("order broken at %d: %d", i, s)
		}
	}
	ms := (last + 1) * 5
	if ms < 170 || ms > 215 {
		t.Fatalf("40 packets at 2 Mbit/s left in %d ms, want about 192", ms)
	}
	// any window of 50 ms carries no more than rate*50ms plus one burst
	for i := 0; i+10 <= len(per); i++ {
		n := 0
		for _, v := range per[i : i+10] {
			n += v
		}
		if n*1200*8 > 2_000_000/20+3*1200*8 {
			t.Fatalf("window at step %d carried %d packets", i, n)
		}
	}
}

func TestIdleBucketDoesNotSaveUpABurst(t *testing.T) {
	p := New(8_000_000, 3)
	t0 := time.Unix(1000, 0)
	drive(p, t0, 400, nil) // two seconds of nothing
	var pkts []*rtp.Packet
	for i := 0; i < 30; i++ {
		pkts = append(pkts, pk(uint16(i), 1200))
	}
	now := t0.Add(400 * Tick)
	p.Push(pkts, now)
	per, _ := drive(p, now, 20, nil)
	for i, n := range per {
		if n > 3 {
			t.Fatalf("after idling, step %d sent %d packets", i, n)
		}
	}
}

func TestRetransmissionsGoFirstAndAreBounded(t *testing.T) {
	p := New(1_000_000, 2)
	t0 := time.Unix(1000, 0)
	p.Step(t0)
	var pkts []*rtp.Packet
	for i := 0; i < 10; i++ {
		pkts = append(pkts, pk(uint16(100+i), 1000))
	}
	p.Push(pkts, t0)
	p.PushRTX(pk(7, 1000), t0)
	_, order := drive(p, t0, 40, nil)
	if order[0] != 7 {
		t.Fatalf("retransmission was not first: %v", order)
	}
	for i := 0; i < 300; i++ {
		p.PushRTX(pk(uint16(i), 200), t0)
	}
	if st := p.Stats(); st.DroppedRTX != 44 {
		t.Fatalf("retransmission queue not bounded: dropped %d", st.DroppedRTX)
	}
}

// A receiver on a line that is too slow asks for everything again. New
// packets must still get every second place, or the newest frame waits behind
// retransmissions of frames nobody can use any more.
func TestRetransmissionsNeverTakeMoreThanEverySecondPlaceWhileNewPacketsWait(t *testing.T) {
	p := New(1_000_000, 2)
	t0 := time.Unix(1000, 0)
	p.Step(t0)
	var pkts []*rtp.Packet
	for i := 0; i < 40; i++ {
		pkts = append(pkts, pk(uint16(1000+i), 1000))
	}
	p.Push(pkts, t0)
	for i := 0; i < 200; i++ {
		p.PushRTX(pk(uint16(i), 1000), t0)
	}
	_, order := drive(p, t0, 400, nil)
	if len(order) < 80 {
		t.Fatalf("only %d packets left in 2 s", len(order))
	}
	newSeen := 0
	for i, s := range order[:80] {
		isNew := s >= 1000
		if isNew {
			newSeen++
		}
		if i > 0 && !isNew && order[i-1] < 1000 && newSeen < 40 {
			t.Fatalf("two retransmissions in a row at place %d while new packets waited: %v", i, order[:i+1])
		}
	}
	if newSeen != 40 {
		t.Fatalf("of the first 80 packets %d were new, want all 40", newSeen)
	}
}

func TestLateTimerCatchesUpWithoutALargeBurst(t *testing.T) {
	// Windows' default timer: a step every 15.6 ms instead of 5.
	p := New(4_000_000, 3)
	now := time.Unix(1000, 0)
	p.Step(now)
	var pkts []*rtp.Packet
	for i := 0; i < 200; i++ {
		pkts = append(pkts, pk(uint16(i), 1200))
	}
	p.Push(pkts, now)
	sent, max := 0, 0
	for i := 0; i < 64; i++ { // one second
		now = now.Add(15600 * time.Microsecond)
		n := len(p.Step(now))
		sent += n
		if n > max {
			max = n
		}
	}
	if max > 9 {
		t.Fatalf("a late step sent %d packets, want at most 3 ticks' worth (9)", max)
	}
	// 4 Mbit/s = 416 packets/s of 1200 bytes; all 200 must be out in a second
	if sent != 200 {
		t.Fatalf("with a 15.6 ms timer only %d of 200 left in one second", sent)
	}
	if st := p.Stats(); st.MaxStepGapMs != 15 {
		t.Fatalf("step gap not recorded: %d", st.MaxStepGapMs)
	}
}

func TestLowRateFloor(t *testing.T) {
	p := New(10, 3)
	if p.Rate() != MinRate {
		t.Fatalf("rate floor: %d", p.Rate())
	}
}

// The pacer hands out at most Burst packets per Tick (600/s at
// burst 3), whatever their size. A frame cut into 15 slices is 15 packets
// however small, so it needs 5 Ticks (25 ms) to leave; at 30 frames/s that
// is 450 of the 600 places a second, and a timer late by a Tick or two
// (Windows' default timer is 15.6 ms) has little room to catch up. One
// slice a frame is one packet. Same bytes, same rate, made-up clock.
// Video in the 15-slice shape (21 packets a frame, 630/s, a replay
// of x264's 15 slices at 2.5 Mbit/s) does not fit at all: the queue grows
// until the streamer's backlog rule drops frames. One slice: 10 packets.
func TestFifteenSlicesFillThePacketBudgetOneSliceDoesNot(t *testing.T) {
	for _, c := range []struct {
		name            string
		perFrame, bytes int
		timerTicks      int // the pacer's timer fires every this many Ticks
	}{
		{"still, 15 slices, 5 ms timer", 15, 40, 1},
		{"still, 1 slice, 5 ms timer", 1, 600, 1},
		{"still, 15 slices, 15 ms timer", 15, 40, 3},
		{"still, 1 slice, 15 ms timer", 1, 600, 3},
		{"video, 21 packets, 15 ms timer", 21, 560, 3},
		{"video, 10 packets, 15 ms timer", 10, 1170, 3},
	} {
		p := New(4_000_000, 3)
		t0 := time.Unix(1000, 0)
		now := t0
		seq := uint16(0)
		var maxDelay time.Duration
		var sumDelay time.Duration
		frames := 0
		pushedAt := map[uint16]time.Time{}
		lastOfFrame := map[uint16]bool{}
		const ticks = 30 * 200 // 30 s
		for i := 1; i <= ticks; i++ {
			now = t0.Add(time.Duration(i) * Tick)
			// a frame every 33.3 ms (on the Tick at or after it)
			if f := int(time.Duration(i) * Tick * 30 / time.Second); f > frames {
				frames = f
				var pkts []*rtp.Packet
				for k := 0; k < c.perFrame; k++ {
					pkts = append(pkts, pk(seq, c.bytes))
					pushedAt[seq] = now
					seq++
				}
				lastOfFrame[seq-1] = true
				p.Push(pkts, now)
			}
			if i%c.timerTicks != 0 {
				continue
			}
			for _, k := range p.Step(now) {
				if lastOfFrame[k.SequenceNumber] {
					d := now.Sub(pushedAt[k.SequenceNumber])
					sumDelay += d
					if d > maxDelay {
						maxDelay = d
					}
				}
			}
		}
		st := p.Stats()
		mean := sumDelay / time.Duration(frames)
		t.Logf("%-32s frame in the pacer: mean %3d ms, max %3d ms; queue at most %d packets",
			c.name, mean.Milliseconds(), maxDelay.Milliseconds(), st.MaxQueuePackets)
		if c.perFrame == 1 && maxDelay > time.Duration(c.timerTicks)*Tick {
			t.Errorf("%s: a one-packet frame waited %v", c.name, maxDelay)
		}
		if c.perFrame == 15 && mean < 3*Tick {
			t.Errorf("%s: a 15-packet frame left in %v, faster than 3 per Tick allows", c.name, mean)
		}
		// 21 x 30 = 630 packets/s against 600 places: the queue never drains
		if c.perFrame == 21 && st.MaxQueuePackets < 300 {
			t.Errorf("%s: queue at most %d; 630 packets/s should not fit 600", c.name, st.MaxQueuePackets)
		}
		if c.perFrame == 10 && st.MaxQueuePackets > 2*c.perFrame {
			t.Errorf("%s: queue reached %d", c.name, st.MaxQueuePackets)
		}
	}
}

// After a stall of the line the viewer asks for the same lost packets every 70 ms, in any order. Each may wait
// only once and those of one request leave in order: doubles filled the queue, and the picture stood for up to 2.4 s.
func TestAPacketAskedForAgainWhileItWaitsIsSentOnceAndInOrder(t *testing.T) {
	p := New(2_000_000, 3)
	t0 := time.Unix(1000, 0)
	p.Step(t0)
	const first, n = uint16(65520), 28 // over the end of the sequence numbers
	for round := 0; round < 4; round++ {
		for i := 0; i < n; i++ {
			if !p.PushRTX(pk(first+uint16((i*11+round*5)%n), 1200), t0) {
				t.Fatalf("round %d: packet %d refused", round, i)
			}
		}
	}
	if w, _ := p.Backlog(t0); w != n {
		t.Fatalf("%d packets wait, %d were lost", w, n)
	}
	_, order := drive(p, t0, 200, nil)
	if len(order) != n {
		t.Fatalf("%d packets sent for %d lost ones", len(order), n)
	}
	for i, s := range order {
		if s != first+uint16(i) {
			t.Fatalf("place %d: packet %d, want %d", i, s, first+uint16(i))
		}
	}
	// One that has left may be lost again: it is taken again.
	p.PushRTX(pk(first, 1200), t0.Add(2*time.Second))
	if w, _ := p.Backlog(t0); w != 1 {
		t.Fatal("a packet that has left was not taken a second time")
	}
}

// What was just sent again may still be on its way when it is asked for once more. It waits behind what was not sent
// again at all: in front of it, those came too late on a line with a round trip of 100 ms.
func TestWhatIsAskedForAgainWaitsBehindWhatWasNeverSentAgain(t *testing.T) {
	p := New(2_000_000, 3)
	t0 := time.Unix(1000, 0)
	p.Step(t0)
	const first, n = uint16(65526), 20
	ask := func(now time.Time) {
		for i := n - 1; i >= 0; i-- {
			p.PushRTX(pk(first+uint16(i), 1200), now)
		}
	}
	ask(t0)
	var order []uint16
	now := t0
	for len(order) < n/2 {
		now = now.Add(Tick)
		for _, k := range p.Step(now) {
			order = append(order, k.SequenceNumber)
		}
	}
	gone := len(order)
	ask(now) // all of them once more: the first `gone` have left, the others still wait
	_, rest := drive(p, now, 200, nil)
	order = append(order, rest...)
	if len(order) != n+gone {
		t.Fatalf("%d packets sent, want %d", len(order), n+gone)
	}
	for i, s := range order {
		if want := first + uint16(i%n); s != want {
			t.Fatalf("place %d: packet %d, want %d (%v)", i, s, want, order)
		}
	}
}
