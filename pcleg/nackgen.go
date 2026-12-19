// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcleg

import (
	"time"
)

// NackGen is the receiver's half of loss repair on the PC leg, on our server.
// It replaces the library NACK generator that a PeerConnection brought: the
// rules are this package's own and testable with a made-up clock.
//
//   - a hole is asked for when it is ReorderGrace old (the tunnel does not
//     reorder, the in-process line model neither);
//   - asked again only after AskEvery (about one round trip), at most MaxAsks
//     times, and never once it is older than GiveUp (by then the frame is too
//     late to show and a key frame is the way out).
type NackGen struct {
	ReorderGrace time.Duration
	AskEvery     time.Duration
	MaxAsks      int
	GiveUp       time.Duration

	have bool
	hi   uint16
	miss map[uint16]*hole

	// Counters since the start.
	Holes, Repaired, Abandoned, Asked uint64
}

type hole struct {
	first, last time.Time
	n           int
}

func NewNackGen() *NackGen {
	return &NackGen{ReorderGrace: 5 * time.Millisecond, AskEvery: 70 * time.Millisecond, MaxAsks: 4, GiveUp: time.Second, miss: map[uint16]*hole{}}
}

// Got records an arriving sequence number. It returns how many NEW holes it
// opened (the loss the rate controller is told about).
func (g *NackGen) Got(seq uint16, now time.Time) (newHoles int) {
	if !g.have {
		g.have, g.hi = true, seq
		return 0
	}
	if _, ok := g.miss[seq]; ok {
		delete(g.miss, seq)
		g.Repaired++
		return 0
	}
	d := seq - g.hi
	if d == 0 || d >= 0x8000 {
		return 0 // a duplicate or an old packet
	}
	if d > 1 {
		n := int(d - 1)
		if n > 1000 { // a jump this large is a restart, not loss
			g.hi = seq
			return 0
		}
		for i := uint16(1); i < d; i++ {
			g.miss[g.hi+i] = &hole{first: now}
		}
		g.Holes += uint64(n)
		newHoles = n
	}
	g.hi = seq
	return newHoles
}

// Due returns the sequence numbers to ask for now, and how many holes were
// given up since the last call.
func (g *NackGen) Due(now time.Time) (ask []uint16, abandoned int) {
	for s, h := range g.miss {
		age := now.Sub(h.first)
		if age > g.GiveUp || (h.n >= g.MaxAsks && now.Sub(h.last) > g.AskEvery) {
			delete(g.miss, s)
			g.Abandoned++
			abandoned++
			continue
		}
		if age < g.ReorderGrace || h.n >= g.MaxAsks || (h.n > 0 && now.Sub(h.last) < g.AskEvery) {
			continue
		}
		h.n++
		h.last = now
		ask = append(ask, s)
	}
	g.Asked += uint64(len(ask))
	return ask, abandoned
}

func (g *NackGen) Open() int { return len(g.miss) }
