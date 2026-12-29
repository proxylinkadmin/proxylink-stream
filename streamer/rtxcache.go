// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"time"

	"github.com/pion/rtp"
)

// RTXCache keeps the last N packets that were sent, by sequence number, so a
// NACK can be answered. Both the streamer and the relay use it: each end
// answers for its own leg from its own copy.
type RTXCache struct {
	mu   sync.Mutex
	ring []rtxEntry
	// MinGap: the same packet is not sent again sooner than this, however
	// often it is asked for.
	MinGap time.Duration
	// MaxAge: a packet first sent longer ago than this is not sent again.
	// Whoever still asks for it has a frame that is too late to show; a key
	// frame request is the way out of that, not more load on the same line.
	MaxAge time.Duration
	// MaxTimes: how often one packet is sent again at most. 8, for a request also counts while the packet still waits
	// in the pacer, where it is queued only once. Whoever asks has its own limit (pcleg.NackGen.MaxAsks).
	MaxTimes int
}

type rtxEntry struct {
	p     *rtp.Packet
	put   time.Time
	last  time.Time
	times int
	ok    bool
}

func NewRTXCache(size int) *RTXCache {
	return &RTXCache{ring: make([]rtxEntry, size), MinGap: 30 * time.Millisecond, MaxAge: time.Second, MaxTimes: 8}
}

func (c *RTXCache) Put(p *rtp.Packet) {
	c.mu.Lock()
	c.ring[int(p.SequenceNumber)%len(c.ring)] = rtxEntry{p: p, put: time.Now(), ok: true}
	c.mu.Unlock()
}

// Get returns the packet with that sequence number if it is still held, is
// not older than MaxAge, was handed out fewer than MaxTimes times and not in
// the last MinGap.
func (c *RTXCache) Get(seq uint16, now time.Time) *rtp.Packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &c.ring[int(seq)%len(c.ring)]
	if !e.ok || e.p.SequenceNumber != seq || now.Sub(e.last) < c.MinGap || now.Sub(e.put) > c.MaxAge || e.times >= c.MaxTimes {
		return nil
	}
	e.last = now
	e.times++
	return e.p
}
