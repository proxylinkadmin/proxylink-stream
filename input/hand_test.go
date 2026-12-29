// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"math/rand"
	"testing"
	"time"
)

// handRig: a pointer that two people move, and a clock.
type handRig struct {
	h    *Hand
	x, y int32
	ok   bool
	now  time.Time
}

func newHandRig() *handRig {
	r := &handRig{ok: true, now: time.Unix(1000, 0)}
	r.h = NewHand(func() (int32, int32, bool) { return r.x, r.y, r.ok })
	r.h.now = func() time.Time { return r.now }
	r.h.watching = true // no goroutine: the test looks by itself
	return r
}

func (r *handRig) technician(x, y int32) (went bool) {
	_ = r.h.Move(func() error { r.x, r.y, went = x, y, true; return nil })
	return went
}

func (r *handRig) person(dx, dy int32) { r.x, r.y = r.x+dx, r.y+dy }
func (r *handRig) pass(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(handLook)
		r.h.mu.Lock()
		r.h.look(r.now)
		r.h.mu.Unlock()
	}
}

func TestAloneTheTechnicianIsNeverHeld(t *testing.T) {
	r := newHandRig()
	for i := int32(0); i < 400; i++ {
		if !r.technician(i*3%800, i*7%600) {
			t.Fatalf("move %d was held", i)
		}
		r.pass(handLook)
	}
}

func TestThePersonsHandHoldsTheTechniciansMoves(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.person(4, 0)
	if !r.technician(200, 200) {
		t.Error("four pixels are no hand yet")
	}
	r.person(4, 0)
	if r.technician(300, 300) || r.x != 204 {
		t.Errorf("the pointer was taken from the person (%d)", r.x)
	}
	for i := 0; i < 80; i++ { // two seconds of a slow hand
		r.person(3, 1)
		if r.technician(300, 300) {
			t.Fatalf("taken after %d steps", i)
		}
		r.pass(handLook)
	}
	r.pass(HandHold - 2*handLook) // the person stands on the button
	if r.technician(300, 300) {
		t.Error("the hold ended early")
	}
	r.pass(3 * handLook)
	if !r.technician(300, 300) || r.h.Held() != 82 {
		t.Errorf("the hold does not end (%d held)", r.h.Held())
	}
}

func TestATableThatShakesIsNoHand(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	for i := 0; i < 50; i++ {
		r.person(2, 0)
		r.pass(handSpan + 2*handLook)
		if !r.technician(100, 100) {
			t.Fatalf("held after %d", i)
		}
	}
}

// A minute of a technician who moves without a stop, beside a mouse that moves by itself: how many of the 2400
// movements arrive. to and fro is a mouse that trembles; the last rows are a program that moves the pointer.
func TestWhatAMouseThatMovesByItselfCosts(t *testing.T) {
	for _, c := range []struct {
		name  string
		px    int32
		every time.Duration
		want  int
	}{
		{"nobody", 0, handLook, 2400},
		{"1 pixel to and fro every 25 ms", 1, 25 * time.Millisecond, 2400},
		{"1 pixel to and fro every 100 ms", 1, 100 * time.Millisecond, 2400},
		{"1 pixel to and fro every 250 ms", 1, 250 * time.Millisecond, 2400},
		{"1 pixel to and fro every 500 ms", 1, 500 * time.Millisecond, 2400},
		{"a program, 10 pixels every second", 10, time.Second, 0},
		{"a program, 10 pixels every 2 s", 10, 2 * time.Second, 600},
		{"a program, 10 pixels every 5 s", 10, 5 * time.Second, 1680},
		{"a program, 10 pixels every 30 s", 10, 30 * time.Second, 2280},
	} {
		r := newHandRig()
		r.technician(100, 100)
		went := 0
		for i := 0; i < 2400; i++ {
			if n := int(c.every / handLook); i%n == 0 {
				d := c.px
				if i/n%2 == 1 {
					d = -d
				}
				r.person(d, 0)
			}
			r.pass(handLook)
			if r.technician(300+int32(i%50), 300) {
				went++
			}
		}
		if went != c.want {
			t.Errorf("%s: %d of 2400 arrive, want %d", c.name, went, c.want)
		}
	}
}

// One real movement, and then the same mouse trembles on: the hold ends all the same.
func TestATremblingMouseDoesNotMakeAHoldLonger(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.person(200, 0)
	if r.technician(300, 300) {
		t.Fatal("no hold")
	}
	for i := 0; i < int(HandHold/handLook)+1; i++ {
		r.person(int32(1-i%2*2), 0)
		r.pass(handLook)
	}
	if !r.technician(300, 300) {
		t.Error("the technician still waits")
	}
}

// A hold is said when it costs something, and not again within the minute.
func TestAHoldIsSaid(t *testing.T) {
	r := newHandRig()
	var said []uint64
	r.h.OnHold(func(held uint64) { said = append(said, held) })
	touch := func() {
		r.person(25, 0) // in two steps, as a hand: one jump back to where the pointer was is an undone move
		r.pass(handLook)
		r.person(25, 0)
		r.technician(1, 1)
		r.technician(1, 1)
		r.pass(HandHold + handLook)
		r.technician(1, 1)
	}
	r.technician(100, 100)
	touch()
	touch()
	r.pass(handTell)
	touch()
	if len(said) != 2 || said[0] != 0 || said[1] != 4 {
		t.Errorf("said %v", said)
	}
}

// At an edge, or between two screens, Windows puts the pointer elsewhere than it was sent.
func TestAPointerThatWindowsStoppedIsNoHand(t *testing.T) {
	r := newHandRig()
	for i := 0; i < 50; i++ {
		went := false
		_ = r.h.Move(func() error { r.x, r.y, went = 799, 599, true; return nil })
		if !went {
			t.Fatal("held")
		}
		r.pass(handLook)
	}
}

func TestAPressOfTheTechnicianIsNeverHeld(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.person(50, 0)
	went := false
	if err := r.h.Other(func() error { went = true; return errors.New("x") }); !went || err == nil {
		t.Error("a press was held, or its error was lost")
	}
}

func TestOnAnotherDesktopNobodyIsHeld(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.ok = false
	r.person(500, 0)
	if !r.technician(1, 1) {
		t.Error("held where the pointer cannot be read")
	}
	r.ok = true
	if !r.technician(2, 2) {
		t.Error("the pointer of before was compared")
	}
}

// With its own goroutine, as in a session: it sees the person between two moves that are far apart, and ends.
func TestTheHandIsSeenBetweenTwoMoves(t *testing.T) {
	var x int32
	h := NewHand(func() (int32, int32, bool) { return x, 0, true })
	move := func(to int32) { _ = h.Move(func() error { x = to; return nil }) }
	move(100)
	h.mu.Lock()
	x += 40
	h.mu.Unlock()
	time.Sleep(4 * handLook)
	move(500)
	if x != 140 || h.Held() != 1 {
		t.Errorf("x=%d held=%d", x, h.Held())
	}
	h.Close()
	time.Sleep(3 * handLook)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.watching {
		t.Error("it still looks after the end")
	}
}

// Measured on Windows 11: when the mouse reports in the moment of a technician's move, that move is undone and the
// pointer is where it was before it. Nobody took it there.
func TestAMoveThatWindowsUndoesIsNoHand(t *testing.T) {
	for off := int32(-1); off <= 1; off++ { // the report's own pixel may be in it
		r := newHandRig()
		for i := int32(0); i < 400; i++ {
			fromX, fromY := r.x, r.y
			if !r.technician(100+i*33%800, 100+i*21%600) {
				t.Fatalf("move %d was held (%d)", i, off)
			}
			if i > 0 && i%50 == 0 { // it was seen three times in four minutes
				r.x, r.y = fromX+off, fromY
			}
			r.pass(handLook)
		}
	}
}

// The same moment, and it is a hand: the pointer goes on from there.
func TestAHandAfterAnUndoneMoveIsAHand(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.technician(133, 121)
	r.x, r.y = 100, 100
	r.pass(handLook)
	r.person(8, 0)
	if r.technician(300, 300) {
		t.Error("the pointer was taken from the person")
	}
}

// Steps of the mouse that fall between the look and the technician's move are never seen. What is left of a tremble
// must not add up over minutes. Ten minutes, one step of ten unseen, at worst all to one side.
func TestATrembleWithUnseenStepsIsNoHand(t *testing.T) {
	for _, oneSide := range []bool{false, true} {
		r, rnd := newHandRig(), rand.New(rand.NewSource(1))
		r.technician(100, 100)
		held := 0
		for i := 0; i < 24000; i++ {
			d := int32(1 - i%2*2)
			if rnd.Float64() >= 0.1 || oneSide && d < 0 {
				r.person(d, 0)
			}
			if !r.technician(int32(100+i*33%800), int32(100+i*21%600)) {
				held++
			}
			r.now = r.now.Add(handLook)
		}
		if most := 60 * 2; held > most { // two holds of the ten minutes
			t.Errorf("%d of 24000 moves were held (all to one side: %v)", held, oneSide)
		}
	}
}

// A technician who hardly moves: where the person's hand ends is then always near to where the pointer was before the
// technician's last event, and "Windows undid it" must not hide the hand.
func TestAHandAgainstATechnicianWhoHardlyMovesIsSeenAtOnce(t *testing.T) {
	for _, c := range []struct {
		speed int32 // pixels a second
		every time.Duration
	}{{300, 12 * time.Millisecond}, {300, 16 * time.Millisecond}, {150, 25 * time.Millisecond}, {500, 25 * time.Millisecond}} {
		for step := int32(0); step <= 2; step++ {
			for phase := time.Duration(0); phase < handLook; phase += time.Millisecond {
				r := newHandRig()
				x, taken, seen := int32(400), time.Duration(0), false
				r.technician(x, 300)
				r.technician(x, 300)
				moved := int32(0)
				for ; taken < time.Second && !seen; taken += time.Millisecond {
					r.now = r.now.Add(time.Millisecond)
					if to := c.speed * int32(taken/time.Millisecond) / 1000; to > moved {
						r.person(moved-to, 0)
						moved = to
					}
					if (taken+phase)%handLook == 0 {
						r.pass(0)
						r.h.mu.Lock()
						r.h.look(r.now)
						r.h.mu.Unlock()
					}
					if taken%c.every == 0 {
						x += step * (1 - 2*int32(taken/c.every%2))
						seen = !r.technician(x, 300)
					}
				}
				if !seen || taken > 110*time.Millisecond {
					t.Errorf("%d px/s, an event every %s of %d px, phase %s: seen %v after %s", c.speed, c.every, step, phase, seen, taken)
				}
			}
		}
	}
}

// The technician rests, the person goes to the bar meanwhile: the technician's first move after it is held.
func TestTheFirstMoveAfterARestDoesNotTakeThePointer(t *testing.T) {
	r := newHandRig()
	r.technician(100, 100)
	r.pass(20 * time.Second)
	for i := 0; i < 10; i++ {
		r.person(5, 0)
		r.pass(handLook)
	}
	if r.technician(300, 300) {
		t.Error("the pointer was taken from the person")
	}
}
