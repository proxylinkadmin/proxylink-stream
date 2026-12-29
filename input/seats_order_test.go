// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"strings"
	"testing"
	"time"
)

// The order in which what waited goes in, and what is refused with it.

// A click or a turn of the wheel whose Ctrl was refused is refused with it.
func TestSeatsAClickNeverComesWithoutItsCtrl(t *testing.T) {
	click := func(r *room, who *guy) {
		t.Helper()
		n := len(r.win.out)
		r.want("the click", who.button(true, 50), Busy)
		r.want("its release", who.button(false, 50), Busy)
		r.want("the wheel", who.wheel(), Busy)
		r.want("reached Windows", len(r.win.out)-n, 0)
		who.up("ControlLeft")
		r.pass(MemberStill)
		r.want("after Ctrl is up at their end: the click", who.button(true, 50), Applied)
		r.want("its release", who.button(false, 50), Applied)
		r.want("the wheel", who.wheel(), Applied)
		r.quiet()
	}
	t.Run("their Ctrl waited too long", func(t *testing.T) {
		r := newRoom(t, member, member)
		a, b := r.all[0], r.all[1]
		a.down("ShiftLeft")
		b.down("ControlLeft")
		n := b.last
		r.pass(KeyWait + 20*time.Millisecond)
		r.want("Ctrl", b.got[n], Busy)
		a.up("ShiftLeft")
		r.pass(PointerOwn)
		click(r, b)
	})
	t.Run("a guest's Ctrl while a member works", func(t *testing.T) {
		r := newRoom(t, member, guest)
		m, g := r.all[0], r.all[1]
		m.tap("KeyA")
		r.want("Ctrl", g.down("ControlLeft"), Busy)
		r.pass(MemberStill)
		click(r, g)
	})
	t.Run("a quiet member's Ctrl, taken away by a guest's move", func(t *testing.T) {
		r := newRoom(t, member, guest)
		m, g := r.all[0], r.all[1]
		m.down("ControlLeft")
		r.pass(DeadHolder)
		g.move(20)
		r.want("Ctrl is up", len(r.win.down), 0)
		click(r, m)
	})
}

// A click never goes in before what the same person typed before it: the holder has left, and nobody has looked at
// what waits yet.
func TestSeatsAClickIsBusyWhileTheirOwnLettersWait(t *testing.T) {
	for _, rights := range [][]byte{{member, member}, {member, member, member}} {
		r := newRoom(t, rights...)
		a, b := r.all[0], r.all[1]
		a.down("ShiftLeft")
		b.down("KeyA")
		a.app.Leave() // no settle
		for _, e := range []Event{
			{Kind: KindButton, Gen: b.app.Gen(), X: 50, Y: 10, Button: BtnLeft, Down: true},
			{Kind: KindWheel, Gen: b.app.Gen(), X: 10, Y: 10, DY: 120},
		} {
			ch, msg := b.s.Seal(e)
			c, err := CheckIngest(IngestKey(b.s.key), b.s.session, ch, msg)
			if err != nil {
				t.Fatal(err)
			}
			_, _, res, _ := b.app.Apply(c.Forward(), r.now)
			r.want("before the letter", res, Busy)
		}
		r.want("nothing yet", r.win.typed(), "")
		b.button(false, 50) // settles
		r.want("the letter", r.win.typed(), "a")
		b.up("KeyA")
		r.quiet()
	}
}

// Of a guest only the keys that write, Space and Backspace are free between a member's letters; every other key waits
// like the guest's Ctrl, and refuses nothing after it (rule 9).
// Between two members every key is free. A key that is new on the list of Codes has to be put in one of these.
func TestSeatsAGuestsKeysThatDisturbWaitForMembers(t *testing.T) {
	free, wait := map[string]bool{}, map[string]bool{}
	for _, c := range strings.Fields("Space Backspace Minus Equal BracketLeft BracketRight Semicolon Quote Backquote " +
		"Backslash Comma Period Slash IntlBackslash IntlRo IntlYen") {
		free[c] = true
	}
	for _, c := range strings.Fields("ArrowUp ArrowDown ArrowLeft ArrowRight Home End PageUp PageDown Insert Delete Tab Enter " +
		"NumpadEnter Escape ContextMenu CapsLock NumLock ScrollLock PrintScreen Pause F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 F11 F12 " +
		"Numpad0 Numpad1 Numpad2 Numpad3 Numpad4 Numpad5 Numpad6 Numpad7 Numpad8 Numpad9 " +
		"NumpadDecimal NumpadAdd NumpadSubtract NumpadMultiply NumpadDivide") {
		wait[c] = true
	}
	for c, k := range Codes {
		if strings.HasPrefix(c, "Key") || strings.HasPrefix(c, "Digit") {
			free[c] = true
		}
		if !free[c] && !wait[c] && !isModifier(k) {
			t.Errorf("%s is neither free nor does it wait", c)
		}
	}
	if len(free) != 16+26+10 || len(free)+len(wait)+8 != len(Codes) { // 8: Shift, Ctrl, Alt, Win, twice each
		t.Fatalf("%d free, %d that wait", len(free), len(wait))
	}
	for k := range wait {
		r := newRoom(t, member, guest)
		m, g := r.all[0], r.all[1]
		m.tap("KeyA")
		r.want(k, g.down(k), Busy)
		r.want(k+": its repeat", g.send(Event{Kind: KindKey, Flags: g.flags(k) | FlagDown | FlagRepeat, Scan: Codes[k].Scan}), Busy)
		r.want(k+": a letter with it down", g.tap("KeyB"), Applied)
		r.want(k+": its key-up", g.up(k), Busy)
		r.pass(MemberStill)
		r.want(k+" once the member is still", g.tap(k), Applied)
		r.quiet()

		r = newRoom(t, member, member)
		r.all[0].tap("KeyA")
		r.want("a member's "+k, r.all[1].tap(k), Applied)
		r.quiet()
	}
	for k := range free {
		r := newRoom(t, member, guest)
		r.all[0].tap("KeyA")
		r.want("a guest's "+k, r.all[1].tap(k), Applied)
		r.quiet()
	}
}

// A member types a password, and a guest presses Tab and Enter all along, as keys and as text: nothing of it goes in
// between.
func TestSeatsAGuestSendsNoHalfPassword(t *testing.T) {
	r := newRoom(t, member, guest)
	m, g := r.all[0], r.all[1]
	for _, c := range "secret" {
		m.tap("Key" + strings.ToUpper(string(c)))
		for _, k := range []string{"Tab", "Enter", "NumpadEnter", "Escape", "ArrowLeft", "Home", "Delete"} {
			r.want("the guest's "+k, g.tap(k), Busy)
		}
		for _, u := range []uint16{'\t', '\r', '\n', 0x7F, 0x85, 0x2028, 0x2029} {
			r.want("as text", g.send(Event{Kind: KindText, Units: []uint16{u}}), Busy)
		}
		r.pass(MemberStill - 100*time.Millisecond)
		r.want("the guest's Enter, late", g.tap("Enter"), Busy)
	}
	r.want("typed", r.win.typed(), "secret")
	r.quiet()
}

func (g *guy) flags(c string) byte {
	if Codes[c].Ext {
		return FlagExtended
	}
	return 0
}

// cutter: an injector whose wait before a Ctrl was cut.
type cutter struct {
	*winSim
	cut bool
}

func (c *cutter) Key(s uint16, e, d bool) error {
	if c.cut && d && s == scanCtrl {
		return ErrCut
	}
	return c.winSim.Key(s, e, d)
}

// A Ctrl whose wait in the injector was cut is a refused Ctrl: the A of a Ctrl+A is no letter.
func TestSeatsACutCtrlTakesWhatFollowsWithIt(t *testing.T) {
	r := newRoom(t, member, guest)
	g := r.all[1]
	c := &cutter{r.win, true}
	g.app.inj = c
	r.want("Ctrl", g.down("ControlLeft"), Stopped)
	c.cut = false
	r.want("A", g.down("KeyA"), Busy)
	r.want("a click", g.button(true, 10), Busy)
	g.up("KeyA")
	g.up("ControlLeft")
	r.want("A alone", g.tap("KeyA"), Applied)
	r.want("typed", r.win.typed(), "a")
	r.quiet()
}

// The console is gone: what waits is refused, what they hold stays, and a Ctrl among it is a refused Ctrl.
func TestSeatsDropWaiting(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	b.down("KeyX")
	a.down("ShiftLeft")
	b.down("ControlLeft")
	n := b.last
	b.app.DropWaiting()
	a.up("ShiftLeft")
	r.want("Ctrl", b.got[n], Busy)
	r.want("A", b.down("KeyA"), Busy)
	r.want("held", b.app.Held(), 1)
	b.up("KeyA")
	b.up("ControlLeft")
	b.up("KeyX")
	r.want("typed", r.win.typed(), "x")
	r.quiet()
}

// Joining at the sign-in screen: a Shift pressed and let go before the click was refused
// with its key-up, stayed refused for good, and the click that ends the hold was busy with it.
func TestSeatsAShiftBeforeTheClickDoesNotKeepThemOut(t *testing.T) {
	for _, key := range []string{"ShiftLeft", "ControlLeft", "AltLeft"} {
		r := newRoom(t, member, member, guest)
		a, b, g := r.all[0], r.all[1], r.all[2]
		in := func(where string, who *guy) {
			t.Helper()
			r.want(where+", "+key+" before the click", who.down(key), SecureDesktop)
			r.want(where+", its key-up", who.up(key), SecureDesktop)
			r.want(where+", the click", who.button(true, 5), Applied)
			who.button(false, 5)
			r.want(where+", a letter", who.tap("KeyA"), Applied)
			r.pass(MemberStill + 100*time.Millisecond)
		}
		r.win.input = "Winlogon"
		r.pass(100 * time.Millisecond)
		r.want("in the first second", b.down(key), SecureDesktop)
		r.want("its key-up", b.up(key), SecureDesktop)
		r.pass(2 * time.Second)
		in("the sign-in screen", a)
		in("the sign-in screen", b)
		c := r.come(member)
		in("who came later", c)
		r.want("the guest there", g.down(key), SecureDesktop)
		r.want("the guest's key-up", g.up(key), SecureDesktop)
		r.win.input = "Default"
		r.pass(2100 * time.Millisecond)
		in("the desktop", b)
		in("the desktop, a guest", g)
		r.quiet()
		// while it is down at their end, the click still waits for it
		r.win.input = "Winlogon"
		r.pass(2100 * time.Millisecond)
		b.down(key)
		r.want("a click with it down", b.button(true, 5), Busy)
		b.button(false, 5)
		b.up(key)
		r.want("a click after it", b.button(true, 5), Applied)
		b.button(false, 5)
		r.quiet()
	}
}
