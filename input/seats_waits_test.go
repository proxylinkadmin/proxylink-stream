// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// What the seats need of the base under them: a text that waits for its turn, the end of
// a text that the injector keeps for the next one, and a key that waited in the injector.

// notepad is Notepad's field: it gets a text through FieldText and keeps its end for the next text.
type notepad struct {
	*winSim
	carry uint16
	fails int           // so many texts do not go in
	slow  time.Duration // before each Ctrl
	tries int
}

func (n *notepad) OtherPerson() { n.carry = 0 }
func (n *notepad) Text(u []uint16) error {
	n.tries++
	if n.fails > 0 {
		n.fails--
		n.carry = 0
		return errors.New("no")
	}
	var t []uint16
	t, n.carry = FieldText(n.carry, u)
	n.out = append(n.out, string(utf16.Decode(t)))
	return nil
}
func (n *notepad) Key(s uint16, e, d bool) error {
	if s == scanCtrl && d {
		time.Sleep(n.slow)
	}
	return n.winSim.Key(s, e, d)
}

func inNotepad(t *testing.T, rights ...byte) (*room, *notepad) {
	r := newRoom(t, rights...)
	n := &notepad{winSim: r.win}
	r.all[0].app.inj = n
	return r, n
}

func (g *guy) text(s string) Result {
	return g.send(Event{Kind: KindText, Units: utf16.Encode([]rune(s))})
}

func long(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		b.WriteString(string(rune('a'+i%26)) + string(rune('0'+i/26%10)))
	}
	return b.String()[:n]
}

// 600 characters while somebody else holds Shift for 300 ms: all of them, in order. Also 512, where the last
// message is as full as those before it.
func TestSeatsALongTextWaitsWhole(t *testing.T) {
	for _, all := range []int{600, 2 * MaxTextUnits} {
		r, _ := inNotepad(t, member, member)
		a, b := r.all[0], r.all[1]
		a.down("ShiftLeft")
		s, parts := long(all), 0
		for i := 0; i < len(s); i += MaxTextUnits {
			r.want("a part", b.text(s[i:min(i+MaxTextUnits, len(s))]), Waits)
			parts++
		}
		r.pass(300 * time.Millisecond)
		a.up("ShiftLeft")
		r.want("what arrived", r.win.typed(), s)
		for _, res := range b.got {
			r.want("an answer", res, Applied)
		}
		r.want("answers", len(b.got), parts)
	}
}

// What one person's text ended with is not for another one's.
func TestSeatsOnePersonsTextDoesNotGoOnWithAnothers(t *testing.T) {
	r, _ := inNotepad(t, member, member)
	a, b := r.all[0], r.all[1]
	a.send(Event{Kind: KindText, Units: []uint16{'x', 0xD83D}}) // half a character
	b.send(Event{Kind: KindText, Units: []uint16{0xDE00, 'y'}})
	r.want("no character of two people", strings.Contains(r.win.typed(), "\U0001F600"), false)
	r.win.out = nil
	a.send(Event{Kind: KindText, Units: []uint16{'x', 0xD83D}})
	a.send(Event{Kind: KindText, Units: []uint16{0xDE00, 'y'}})
	r.want("their own", r.win.typed(), "x\U0001F600y")
}

// A Ctrl that waited in the injector is let go 30 s after it went down, not 30 s and the wait.
func TestSeatsAKeyThatWaitedIsHeldSinceItWentDown(t *testing.T) {
	r, n := inNotepad(t, member, member)
	n.slow = 600 * time.Millisecond
	a, b := r.all[0], r.all[1]
	r.want("the other one's", b.down("KeyX"), Applied)
	r.pass(100 * time.Millisecond)
	r.want("Ctrl", a.down("ControlLeft"), Applied)
	r.now = r.now.Add(n.slow)
	a.app.Waited(n.slow, r.now) // as the loop says it
	down := r.now
	r.now = down.Add(HoldLimit - 200*time.Millisecond)
	a.app.Tick(r.now)
	b.app.Tick(r.now)
	r.want("still down", a.app.Held(), 1)
	r.want("x, which went down before the wait: that time is not counted", b.app.Held(), 1)
	r.now = down.Add(HoldLimit + 200*time.Millisecond)
	a.app.Tick(r.now)
	r.want("let go", a.app.Held(), 0)
}

// A's text ends in a CR and B's begins with an LF: two line ends. One person's own CR LF is one.
func TestSeatsTwoPeoplesLineEndsAreTwo(t *testing.T) {
	r, _ := inNotepad(t, member, member)
	a, b := r.all[0], r.all[1]
	a.text("x\r")
	b.text("\ny")
	r.want("two people", r.win.typed(), "x\r\n\r\ny")
	r.win.out = nil
	a.text("x\r")
	a.text("\ny")
	r.want("one person", r.win.typed(), "x\r\ny")
}

// The real one (Late) forgets it too.
func TestSeatsLateForgetsAnotherPersonsEnd(t *testing.T) {
	l := &Late{carry: '\r'}
	var _ carrier = l
	l.OtherPerson()
	if l.carry != 0 {
		t.Fatal("kept")
	}
}

// A part of a long text that waited and did not go in: the rest does not either, and only theirs.
func TestSeatsTheRestOfATextThatFailedIsRefusedAlsoAfterAWait(t *testing.T) {
	r, n := inNotepad(t, member, member, member)
	a, b, c := r.all[0], r.all[1], r.all[2]
	a.down("ShiftLeft")
	n.fails = 1
	s := long(600)
	for i := 0; i < len(s); i += MaxTextUnits {
		b.text(s[i:min(i+MaxTextUnits, len(s))])
	}
	c.text("another one's")
	r.pass(100 * time.Millisecond)
	a.up("ShiftLeft")
	r.want("what arrived", r.win.typed(), "another one's")
	r.want("tried", n.tries, 2)
	for seq, res := range b.got {
		r.want("the answer to "+string(rune('0'+seq)), res, InjectFailed)
	}
	r.pass(oneText)
	r.want("typed again later", b.text("again"), Applied)
}
