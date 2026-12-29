// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"sync"
	"time"
)

// Hand lets the person at the PC have the pointer. There is one pointer and two people: every move of the
// technician puts it where the technician's is, so while that one moves, the person cannot bring it to a
// button, and a click of theirs lands somewhere else. When the person moves the mouse, the technician's
// moves are dropped until the person has left it alone for HandHold, and so are turns of the wheel: each of
// them would bring the pointer to the technician's place first. A press is never held, it names its own place. So
// a button is easier to reach for the person, and not more than that: a technician who clicks without a stop
// still takes the pointer away.
//
// How the person is noticed: the pointer is read back after everything that was sent, and when it is
// found somewhere else later, it was not the technician who moved it. That needs no hook and no list of
// devices. Steps are added up with their direction, and only those of the last moment, so a mouse that trembles to and
// fro on its place is no hand, also when some of its steps fall between two looks. When the mouse reports in the very
// moment of a technician's move, Windows may undo that move: a pointer that is back where it was before it is no hand.
// That is rare (three times in four minutes beside a mouse that never rests), and a hand that pulls against a technician
// who hardly moves looks the same: so it is believed once in handUndone.
// The looking goes on as long as the session does: the technician's first move after a rest must not take the pointer
// from a person who is on the way to End session.
// A program that moves the pointer by itself cannot be told from a hand and is taken for the person: the technician waits after each of its
// movements, and one that moves it again within HandHold keeps them waiting.
type Hand struct {
	at  func() (x, y int32, ok bool) // where the pointer is now; not ok: not known (another desktop)
	now func() time.Time

	mu       sync.Mutex
	x, y     int32
	known    bool // x, y is where the pointer was left
	wasX     int32
	wasY     int32
	was      bool       // wasX, wasY is where the pointer was before the technician's last event
	steps    []handStep // the person's of the last handSpan
	undone   time.Time  // when Windows last undid a move
	until    time.Time  // the technician's moves wait until then
	watching bool
	closed   bool
	held     uint64

	told    func(held uint64) // see OnHold
	toldAt  time.Time
	holding bool // a movement was dropped in the hold that lasts
}

const (
	// HandHold: long enough to reach a button, stop on it and press.
	HandHold = 1500 * time.Millisecond
	// handLook: how often the pointer is looked at, from the technician's first event until Close.
	handLook = 25 * time.Millisecond
	// handFar: so many pixels away within handSpan are a hand. Less is a table that shakes.
	handFar  = 6
	handSpan = 300 * time.Millisecond
	// handBack: so near to where it was before the technician's move, the pointer was put back by Windows.
	handBack = 2
	// handUndone: a second move that is undone sooner than this was a hand.
	handUndone = time.Second
	// handTell: OnHold is not called more often.
	handTell = time.Minute
)

type handStep struct {
	at     time.Time
	dx, dy int32
}

func NewHand(at func() (x, y int32, ok bool)) *Hand { return &Hand{at: at, now: time.Now} }

// OnHold: f is called when a hold begins to cost the technician movements, at most once a minute. held: how
// many were dropped before. To be set before the first event.
func (h *Hand) OnHold(f func(held uint64)) { h.told = f }

// Move sends a move of the technician's or a turn of the wheel, unless the person has the pointer. One that is
// dropped is no error.
func (h *Hand) Move(send func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.look(now)
	if now.Before(h.until) {
		if !h.holding && h.told != nil && (h.toldAt.IsZero() || now.Sub(h.toldAt) >= handTell) {
			h.toldAt = now
			h.told(h.held)
		}
		h.holding = true
		h.held++
		h.keepLooking()
		return nil
	}
	h.holding = false
	return h.send(now, send)
}

// Other sends a press or a release. It is never held.
func (h *Hand) Other(send func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.look(now)
	return h.send(now, send)
}

func (h *Hand) send(now time.Time, send func() error) error {
	h.wasX, h.wasY, h.was = h.x, h.y, h.known
	err := send()
	h.x, h.y, h.known = h.at() // where Windows really put it: at an edge that is not where it was sent
	h.keepLooking()
	return err
}

// look: did somebody else move the pointer since it was left?
func (h *Hand) look(now time.Time) {
	x, y, ok := h.at()
	if !ok {
		h.known = false
		return
	}
	if h.known && (x != h.x || y != h.y) {
		dx, dy := x-h.x, y-h.y
		far := max(abs32(dx), abs32(dy)) > handBack // else it is a step of a tremble, and all of those are added up
		back := h.was && far && max(abs32(x-h.wasX), abs32(y-h.wasY)) <= handBack
		if back && (h.undone.IsZero() || now.Sub(h.undone) >= handUndone) {
			h.was, h.undone = false, now // once for each move
		} else {
			h.step(now, dx, dy)
		}
	}
	h.x, h.y, h.known = x, y, true
}

func (h *Hand) step(now time.Time, dx, dy int32) {
	old := 0
	for old < len(h.steps) && now.Sub(h.steps[old].at) > handSpan {
		old++
	}
	h.steps = append(h.steps[:0], h.steps[old:]...)
	h.steps = append(h.steps, handStep{now, dx, dy})
	dx, dy = 0, 0
	for _, s := range h.steps {
		dx, dy = dx+s.dx, dy+s.dy
	}
	if max(abs32(dx), abs32(dy)) >= handFar {
		h.until = now.Add(HandHold)
		h.steps = h.steps[:0] // a longer hold needs a new way
	}
}

func (h *Hand) keepLooking() {
	if h.watching || h.closed {
		return
	}
	h.watching = true
	go func() {
		for {
			time.Sleep(handLook)
			h.mu.Lock()
			if h.closed {
				h.watching = false
				h.mu.Unlock()
				return
			}
			h.look(h.now())
			h.mu.Unlock()
		}
	}()
}

// Held: how many moves were dropped.
func (h *Hand) Held() uint64 { h.mu.Lock(); defer h.mu.Unlock(); return h.held }

func (h *Hand) Close() { h.mu.Lock(); h.closed = true; h.mu.Unlock() }

func abs32(v int32) int32 {
	if v < 0 {
		return -v
	}
	return v
}
