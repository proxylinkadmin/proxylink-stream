// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// A copy made with the mouse or in a menu: a get that names any press of a member's is answered with text only when the
// clipboard changed after that press (copied.go, remember). The clipboard always holds two characters here, and the made-up
// Windows changes it at every C; everything else copies with lands().

const scShiftL, scEnter, scIns, scDel = 0x2A, 0x1C, 0x52, 0x53

func ext(scan uint16, down bool) input.Event {
	e := key(scan, down)
	e.Flags |= input.FlagExtended
	return e
}

// clicksOn: a button goes down and up; the number of its down.
func (p *person) clicksOn(b byte) uint64 {
	p.r.t.Helper()
	p.has("the picture's number", func() bool { return p.st.Gen > 0 })
	d, u := p.at(input.KindButton, true), p.at(input.KindButton, false)
	d.Button, u.Button = b, b
	n := p.send(d)
	p.must(input.Applied, u)
	return n
}

// taps: a key goes down and up, inside the keys that are held; the number of its down.
func (p *person) taps(down, up input.Event, held ...input.Event) uint64 {
	p.r.t.Helper()
	for _, h := range held {
		p.must(input.Applied, h)
	}
	n := p.send(down)
	p.must(input.Applied, up)
	for _, h := range held {
		h.Flags &^= input.FlagDown
		p.must(input.Applied, h)
	}
	return n
}

func TestEveryPressOfAMembersThatMayCopyIsProven(t *testing.T) {
	for _, c := range []struct {
		what  string
		press func(p *person) uint64
		yes   bool
	}{
		{"the left button", func(p *person) uint64 { return p.clicksOn(input.BtnLeft) }, true},
		{"the right button", func(p *person) uint64 { return p.clicksOn(input.BtnRight) }, true},
		{"the middle button", func(p *person) uint64 { return p.clicksOn(input.BtnMiddle) }, true},
		{"Enter", func(p *person) uint64 { return p.taps(key(scEnter, true), key(scEnter, false)) }, true},
		{"the number pad's Enter", func(p *person) uint64 { return p.taps(ext(scEnter, true), ext(scEnter, false)) }, true},
		{"Space", func(p *person) uint64 { return p.taps(key(scSpace, true), key(scSpace, false)) }, true},
		{"Ctrl+Insert", func(p *person) uint64 { return p.taps(ext(scIns, true), ext(scIns, false), key(scCtrl, true)) }, true},
		{"Shift+Delete", func(p *person) uint64 { return p.taps(ext(scDel, true), ext(scDel, false), key(scShiftL, true)) }, true},
		{"C without Ctrl", func(p *person) uint64 { return p.taps(key(scC, true), key(scC, false)) }, true},
		{"X without Ctrl", func(p *person) uint64 { return p.taps(key(scX, true), key(scX, false)) }, true},
		{"another letter", func(p *person) uint64 { return p.taps(key(scA, true), key(scA, false)) }, false},
		{"Insert alone", func(p *person) uint64 { return p.taps(ext(scIns, true), ext(scIns, false)) }, false},
		{"Delete alone", func(p *person) uint64 { return p.taps(ext(scDel, true), ext(scDel, false)) }, false},
		{"Shift+Insert, a paste", func(p *person) uint64 { return p.taps(ext(scIns, true), ext(scIns, false), key(scShiftL, true)) }, false},
		{"the number pad's 0", func(p *person) uint64 { return p.taps(key(scIns, true), key(scIns, false), key(scCtrl, true)) }, false},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			r := newCrowdNow(t, nil)
			p := r.comes(0, member)
			k := c.press(p)
			if copies := c.what == "C without Ctrl"; !copies {
				p.reads("nothing changed yet", k, false)
			}
			r.lands()
			p.reads("the clipboard changed", k, c.yes)
		})
	}
}

// Two memories: what follows a Ctrl+C does not take its proof away, nor the other way round.
func TestAClickDoesNotWipeTheCopyKeysProof(t *testing.T) {
	r := newCrowdNow(t, nil)
	p := r.comes(0, member)
	k := p.copies()
	b := p.clicksOn(input.BtnLeft)
	p.reads("the click just after it copied nothing", b, false)
	p.reads("the copy key", k, true)
	b = p.clicksOn(input.BtnLeft)
	r.lands()
	p.taps(key(scA, true), key(scA, false))
	k = p.copies()
	p.reads("the click before the newest copy key", b, true)
	p.reads("the newest copy key", k, true)
	b2 := p.clicksOn(input.BtnLeft)
	r.lands()
	p.reads("an older click", b, false)
	p.reads("the newest click", b2, true)
}

func TestAPressIsGoodForThreeSeconds(t *testing.T) {
	r := newCrowdNow(t, nil)
	p := r.comes(0, member)
	k := p.clicksOn(input.BtnLeft)
	time.Sleep(3100 * time.Millisecond)
	r.lands() // the person at the PC, later
	p.reads("a change after three seconds", k, false)
}

// Our own text on the clipboard is not what they copied.
func TestAPutEndsThePressBeforeIt(t *testing.T) {
	r := newCrowdNow(t, nil)
	p := r.comes(0, member)
	k := p.clicksOn(input.BtnRight)
	p.must(input.Applied, input.Event{Kind: input.KindClipPut, Units: []uint16{'h', 'i'}})
	r.lands() // that was the put
	p.reads("the press before the put", k, false)
	k = p.clicksOn(input.BtnLeft)
	r.lands()
	p.reads("a press after it", k, true)
}

// A guest may press nothing between their copy and the read, so a press gives them nothing. Also with the Files tick.
func TestAPressGivesAGuestNothing(t *testing.T) {
	r := newCrowdNow(t, nil)
	g := r.comes(0, guestFiles)
	for what, press := range map[string]func() uint64{
		"a click":      func() uint64 { return g.clicksOn(input.BtnLeft) },
		"Enter":        func() uint64 { return g.taps(key(scEnter, true), key(scEnter, false)) },
		"Ctrl+Insert":  func() uint64 { return g.taps(ext(scIns, true), ext(scIns, false), key(scCtrl, true)) },
		"Shift+Delete": func() uint64 { return g.taps(ext(scDel, true), ext(scDel, false), key(scShiftL, true)) },
		"a letter C":   func() uint64 { return g.taps(key(scC, true), key(scC, false)) },
	} {
		k := press()
		r.lands()
		g.reads(what, k, false)
	}
	g.reads("their own Ctrl+C", g.copies(), true)
}

// A colleague's Copy button, in a slow program too, must not come with this person's click. The keys' proof stays as it was.
func TestAColleaguesPressEndsTheProofOfAPress(t *testing.T) {
	r := newCrowdNow(t, nil)
	a, b := r.comes(0, member), r.comes(1, member)
	time.Sleep(nobodyElse)
	k := a.clicksOn(input.BtnLeft)
	r.lands()
	a.reads("beside somebody who does nothing", k, true)
	k = a.clicksOn(input.BtnLeft)
	b.clicksOn(input.BtnLeft)
	r.lands()
	a.reads("a colleague clicked since", k, false)
	time.Sleep(nobodyElse)
	b.clicksOn(input.BtnLeft)
	time.Sleep(400 * time.Millisecond) // the pointer is free again
	k = a.clicksOn(input.BtnLeft)
	r.lands()
	a.reads("a colleague clicked just before", k, false)
	k = a.copies()
	b.clicksOn(input.BtnLeft)
	a.reads("the copy key is as it was", k, true)
}

// The click that ends a hold is for the picture, not for a menu: it proves nothing, and the one after it does. A lock that is
// over again takes both memories.
func TestALockEndsThePress(t *testing.T) {
	r := newCrowdNow(t, nil)
	p := r.comes(0, member)
	k, b := p.copies(), p.clicksOn(input.BtnLeft)
	r.lands()
	r.inj.setDesk("Winlogon")
	p.has("the lock", func() bool { return p.st.Desktop == "Winlogon" })
	r.inj.setDesk("Default")
	p.has("the hold asks for a click", func() bool { return p.st.Desktop == "Default" && p.st.Hold == input.HoldClick })
	ends := p.clicksOn(input.BtnLeft)
	r.lands()
	p.reads("the copy key from before the lock", k, false)
	p.reads("the press from before the lock", b, false)
	p.reads("the click that ended the hold", ends, false)
	b = p.clicksOn(input.BtnLeft)
	r.lands()
	p.reads("the next click", b, true)
}
