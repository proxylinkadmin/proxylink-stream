// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"sync"
	"time"
)

// Gate is ingest's side (in the tests, ingest and the edge are one process,
// the relay). Its order:
//
//	closed -> dropped UNREAD (a terminate's first act) ->
//	shape and ingest MAC -> sequence -> body -> channel -> right -> cap -> code
//
// so a forged message is neither forwarded nor written to the key log.
type Gate struct {
	mu        sync.Mutex
	ingestKey []byte
	session   [16]byte
	rights    byte
	win       [2]Window
	lim       *Limiter
	closed    bool

	Counts map[Result]uint64
	Closed uint64 // messages dropped unread after Close
}

func NewGate(session [16]byte, ingestKey []byte, rights byte) *Gate {
	return &Gate{ingestKey: ingestKey, session: session, rights: rights, lim: NewLimiter(), Counts: map[Result]uint64{}}
}

// Close: from now on every message is dropped unread. Never undone.
func (g *Gate) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// Snapshot: the refusals by result, and how many were dropped after Close.
func (g *Gate) Snapshot() (map[Result]uint64, uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := make(map[Result]uint64, len(g.Counts))
	for k, v := range g.Counts {
		m[k] = v
	}
	return m, g.Closed
}

func (g *Gate) IsClosed() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.closed }

// Check one browser message. fwd is nil unless the message may go to the PC.
func (g *Gate) Check(ch byte, msg []byte, now time.Time) (fwd []byte, ev Event, seq uint64, res Result) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		g.Closed++
		return nil, ev, 0, Stopped
	}
	res, ev, c := g.check(ch, msg, now)
	seq = c.Seq
	if res != Applied {
		g.Counts[res]++
		return nil, ev, seq, res
	}
	return c.Forward(), ev, seq, Applied
}

func (g *Gate) check(ch byte, msg []byte, now time.Time) (Result, Event, Checked) {
	if g.ingestKey == nil || g.rights&(RightInput|RightClipToPC|RightClipFromPC) == 0 {
		return NoRight, Event{}, Checked{}
	}
	c, err := CheckIngest(g.ingestKey, g.session, ch, msg)
	if err != nil {
		if err == ErrShape {
			return BadBody, Event{}, Checked{}
		}
		return BadMAC, Event{}, Checked{}
	}
	w := &g.win[0]
	if ch == ChanMove {
		w = &g.win[1]
	}
	if !w.Take(c.Seq) {
		return Replay, Event{}, c
	}
	ev, err := Decode(c.Body)
	if err != nil || Channel(ev.Kind) != ch {
		return BadBody, Event{}, c
	}
	ok := g.rights&RightInput != 0
	switch ev.Kind {
	case KindClipPut:
		ok = g.rights&RightClipToPC != 0
	case KindClipFiles:
		ok = mayPasteFiles(g.rights)
	case KindClipGet:
		ok = g.rights&RightClipFromPC != 0
	}
	if !ok {
		return NoRight, ev, c
	}
	if !g.lim.Allow(ev, now) {
		return RateCapped, ev, c
	}
	if ev.Kind == KindKey && !Allowed(ev.Scan, ev.Extended()) {
		return BadCode, ev, c
	}
	return Applied, ev, c
}
