// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtp"
)

// One key frame at a time.
//
// A key frame of a screen full of text takes the line for half a second and more, and until its last packet is
// there the page goes on asking for one. Every request made in that time is answered by the key frame that is
// already on its way: a second one would only push the first picture further off. So a request does nothing
//   - while one is asked for and not encoded yet (sess.keyDue), or being encoded: 50 to 350 ms on a small PC,
//     and nobody asked for the first one of an encoder,
//   - until the last packet of it has left the pacer, and keyLands after that, for the way there and for a
//     request that was sent before it arrived.
// Whoever still has no picture then asks again: browsers do so several times a second. The packets lost out of
// the key frame come again by NACK like any others.
//
// Not for forceKey (the picture after a change of desktop): what is on its way there shows the wrong desktop.

const keyLands = 250 * time.Millisecond

type keyFlight struct {
	making atomic.Bool                // the picture in the encoder is to be a key frame
	last   atomic.Pointer[rtp.Packet] // the last packet of the newest key frame, until it leaves
	left   atomic.Int64               // when it left, unix ms
}

// pushed: a key frame goes to the pacer.
func (k *keyFlight) pushed(pk []*rtp.Packet) {
	if len(pk) > 0 {
		k.last.Store(pk[len(pk)-1])
	}
}

// gone: the pacer let a packet go.
func (k *keyFlight) gone(p *rtp.Packet, now time.Time) {
	if k.last.Load() == p {
		k.left.Store(now.UnixMilli()) // before the pointer goes: there is no moment in which neither says so
		k.last.CompareAndSwap(p, nil)
	}
}

// inAir: a key frame is on its way.
func (k *keyFlight) inAir(now time.Time) bool {
	return k.making.Load() || k.last.Load() != nil || now.UnixMilli()-k.left.Load() < keyLands.Milliseconds()
}

// focuser: an encoder that makes the place the person looks at sharp first.
type focuser interface{ SetFocus(x, y int) }

// lookAt: the pointer is at (px, py) of the picture.
func (x *sess) lookAt(px, py int) {
	x.encMu.Lock()
	e, ok := x.enc.(focuser)
	x.encMu.Unlock()
	if ok {
		e.SetFocus(px, py)
	}
}

// repairer: an encoder that can repair a loss from an older picture the viewer has.
type repairer interface {
	RequestRepair(lastGood uint64)
	Number() uint64 // of the picture Encode gave last
}

// repairAge: a picture sent so long before a viewer said it lost one was decoded by it: a browser that misses
// a picture stands still and says so within 3 s.
const repairAge = 3500 * time.Millisecond

// shown keeps the numbers of the pictures of the last seconds.
type shown struct {
	mu     sync.Mutex
	list   []shownPic
	repair time.Time // when a repair was asked for last
}

type shownPic struct {
	n  uint64
	at time.Time
}

func (s *shown) add(n uint64, at time.Time, key bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key && len(s.list) > 0 && n < s.list[len(s.list)-1].n {
		s.list = s.list[:0] // another encoder counts from 1
	}
	s.list = append(s.list, shownPic{n, at})
	for len(s.list) > 1 && at.Sub(s.list[1].at) >= repairAge {
		s.list = s.list[1:]
	}
}

// good: the newest picture the viewer surely has, 0: none, or a repair has just been tried and did not help.
func (s *shown) good(now time.Time) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.list) == 0 || now.Sub(s.list[0].at) < repairAge || now.Sub(s.repair) < repairAge {
		return 0
	}
	s.repair = now
	return s.list[0].n
}

// askRepair: a viewer lost a picture. False: it needs a key frame.
func (x *sess) askRepair(now time.Time) bool {
	if !x.a.cfg.Repair || x.keyDue.Load() || x.flight.inAir(now) {
		return false // askKey says what becomes of it
	}
	x.encMu.Lock()
	defer x.encMu.Unlock()
	e, ok := x.enc.(repairer)
	if !ok {
		return false
	}
	n := x.shown.good(now)
	if n == 0 {
		return false
	}
	e.RequestRepair(n)
	x.count(func(s *Stats) { s.Repairs++ })
	return true
}
