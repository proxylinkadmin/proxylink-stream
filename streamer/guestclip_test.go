// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// What a guest may read of the PC's clipboard (guestclip.go). The clipboard always holds two characters here.

const guestFiles = "screen,input,files,clipboard,guest"
const scC, scSpace = 0x2E, 0x39

// nobodyElse: a guest's copy key proves something again only when nobody else did anything for this long (copyProofAge).
const nobodyElse = 3100 * time.Millisecond

// units: how much text the PC gave for a get. k = 0: the button.
func (p *person) units(k uint64) uint16 {
	p.r.t.Helper()
	ask := input.Event{Kind: input.KindClipGet, CopyKey: k}
	r := p.answer(ask)
	for i := 0; i < 2 && r == input.RateCapped; i++ {
		time.Sleep(1050 * time.Millisecond) // four at once, then one a second
		r = p.answer(ask)
	}
	if r != input.Applied {
		p.r.t.Fatalf("a get is answered %s", r)
	}
	p.r.l.mu.Lock()
	defer p.r.l.mu.Unlock()
	return p.acks[p.sent].N
}

// copies: Ctrl+C, and the number of its C.
func (p *person) copies() uint64 {
	p.r.t.Helper()
	p.must(input.Applied, key(scCtrl, true))
	n := p.send(key(scC, true))
	p.must(input.Applied, key(scC, false))
	p.must(input.Applied, key(scCtrl, false))
	return n
}

func (p *person) reads(what string, k uint64, yes bool) {
	p.r.t.Helper()
	if n := p.units(k); (n > 0) != yes {
		p.r.t.Fatalf("%s: %d characters, want some: %v\n%s", what, n, yes, p.r.l.text())
	}
	time.Sleep(30 * time.Millisecond)
}

// lands: a program puts something on the clipboard.
func (r *crowdRig) lands() { r.inj.mu.Lock(); r.inj.clip++; r.inj.mu.Unlock() }

func TestAGuestsCopyNeedsTheirOwnCtrl(t *testing.T) {
	r := newCrowd(t, nil)
	g := r.comes(0, guestFiles)
	g.reads("their Ctrl+C", g.copies(), true)
	k := g.send(key(scC, true)) // the clipboard changes with it all the same, as when the person at the PC copies
	g.must(input.Applied, key(scC, false))
	g.reads("a plain c", k, false)
	r2 := newCrowdNow(t, nil)
	m := r2.comes(0, member)
	k = m.send(key(scC, true))
	m.must(input.Applied, key(scC, false))
	m.reads("a member's is their page's to say, as before", k, true)
}

func TestAnythingSomebodyElseDoesEndsAGuestsProof(t *testing.T) {
	r := newCrowd(t, nil)
	m, g := r.comes(0, member), r.comes(1, guestFiles)
	time.Sleep(nobodyElse)
	g.reads("beside a member who does nothing", g.copies(), true)
	k := g.copies()
	m.must(input.Applied, m.at(input.KindButton, true)) // a program's own Copy button, with the mouse
	m.must(input.Applied, m.at(input.KindButton, false))
	g.reads("a member clicked since", k, false)
	time.Sleep(nobodyElse)
	k = g.copies()
	r.comes(2, member)
	g.reads("somebody came in since", k, false)
}

// A member's copy in a slow program lands after the guest's key: what others did just before it counts too.
func TestWhatSomebodyElseDidJustBeforeAGuestsKey(t *testing.T) {
	r := newCrowd(t, nil)
	m, g := r.comes(0, member), r.comes(1, guestFiles)
	time.Sleep(nobodyElse)
	m.copies()
	time.Sleep(input.MemberStill + 100*time.Millisecond) // the guest's keys work again
	k := g.copies()
	r.lands()
	g.reads("a member copied 1.1 s before", k, false)
	time.Sleep(nobodyElse)
	m.must(input.Applied, m.at(input.KindMove, false))
	time.Sleep(input.MemberStill + 100*time.Millisecond)
	g.reads("a member only moved the mouse", g.copies(), true)
	time.Sleep(nobodyElse)
	m.tag(pcctl.TypeStop, []byte("left"))
	m.has("their end", func() bool { return len(m.ended) == 1 })
	k = g.copies()
	r.lands()
	g.reads("a member has just left", k, false)
	time.Sleep(nobodyElse)
	g.reads("alone for a while", g.copies(), true)
}

// The page hides the button from a guest; a page that asks all the same gets nothing.
func TestTheButtonGivesAGuestNothing(t *testing.T) {
	r := newCrowd(t, nil)
	g := r.comes(0, guestFiles)
	g.reads("what was there before them", 0, false)
	r.lands()
	g.reads("what is new", 0, false)
	k := g.copies()
	g.reads("their own copy, by the button", 0, false)
	g.reads("... and by its key", k, true)
	m := r.comes(1, member)
	r.lands()
	g.reads("beside somebody", 0, false)
	m.reads("a member's button", 0, true)
}

// A program that only promised its content delivers it when somebody pastes, and the clipboard's number rises then: what a
// member copied before would look like the guest's own. So their proof ends with whatever they do themselves that may paste.
func TestAGuestsOwnNextStepEndsTheirProof(t *testing.T) {
	r := newCrowd(t, nil)
	g := r.comes(0, guestFiles)
	does := func(e ...input.Event) func() {
		return func() {
			for _, e := range e {
				if e.Kind == input.KindButton || e.Kind == input.KindWheel {
					e.Gen = g.now().st.Gen
				}
				g.must(input.Applied, e)
			}
		}
	}
	repeat := func(scan uint16) input.Event { e := key(scan, true); e.Flags |= input.FlagRepeat; return e }
	for _, c := range []struct {
		what string
		do   func()
		yes  bool
	}{
		{"nothing", func() {}, true},
		{"they let go of C and Ctrl once more", does(key(scC, false), key(scCtrl, false)), true},
		{"a letter", does(key(scA, true), key(scA, false)), false},
		{"Ctrl alone", does(key(scCtrl, true), key(scCtrl, false)), false},
		{"Ctrl+V", does(key(scCtrl, true), key(0x2F, true), key(0x2F, false), key(scCtrl, false)), false},
		{"a click", does(g.at(input.KindButton, true), g.at(input.KindButton, false)), false},
		{"the wheel", does(input.Event{Kind: input.KindWheel, X: 20, Y: 20, DY: 120}), false},
		{"a text", does(input.Event{Kind: input.KindText, Units: []uint16{'x'}}), false},
	} {
		k := g.copies()
		c.do()
		r.lands() // the promise is kept
		g.reads(c.what, k, c.yes)
	}
	// a held Ctrl+C repeats; the newest C is the copy key then
	g.must(input.Applied, key(scCtrl, true))
	k := g.send(key(scC, true))
	g.must(input.Applied, repeat(scCtrl))
	g.must(input.Applied, repeat(scC))
	g.reads("a held Ctrl and C repeat", k, true)
	g.must(input.Applied, key(scC, false))
	g.must(input.Applied, key(scCtrl, false))
	// the page's word is not believed: this X is a new one, and may be Exit in an open menu
	k = g.copies()
	g.must(input.Applied, repeat(scX))
	r.lands()
	g.reads("an X that is only called a repeat", k, false)
	g.must(input.Applied, key(scX, false))
	// what was down before the copy key and comes up after it
	release := input.Event{Kind: input.KindRelease}
	button := func(down bool) input.Event { e := g.at(input.KindButton, down); e.Gen = g.now().st.Gen; return e }
	for _, c := range []struct {
		what     string
		down, up input.Event
	}{
		{"Space comes up", key(scSpace, true), key(scSpace, false)},
		{"Space, by their page's release", key(scSpace, true), release},
		{"another key comes up", key(scA, true), key(scA, false)},
		{"the button comes up", button(true), button(false)},
		{"the button, by their page's release", button(true), release},
	} {
		g.must(input.Applied, c.down)
		k := g.copies()
		g.must(input.Applied, c.up)
		r.lands()
		g.reads(c.what, k, false)
	}
	g.reads("and then a copy of their own", g.copies(), true)
}

func TestSeatsAGuestAloneHasFiles(t *testing.T) {
	r := newCrowd(t, nil)
	r.comes(0, guestFiles)
	r.until("a files connection", func() bool { s := r.agent.LastStats(); return s != nil && s.Files != nil && s.Files.Dials == 1 })
}

// The lock and sign-in screen, through the whole PC: the state says that input goes in, and it does.
func TestAGuestSignsIn(t *testing.T) {
	r := newCrowd(t, nil)
	r.inj.setDesk("Winlogon")
	g := r.comes(0, guestFiles)
	g.has("the hold asks for a click", func() bool { return g.st.Desktop == "Winlogon" && g.st.Hold == input.HoldClick && !g.st.Secure })
	g.must(input.SecureDesktop, key(scB, true))
	g.must(input.Applied, g.at(input.KindButton, true))
	g.must(input.Applied, g.at(input.KindButton, false))
	g.types(scB)
	g.must(input.SecureDesktop, input.Event{Kind: input.KindClipGet})
	g.must(input.SecureDesktop, input.Event{Kind: input.KindClipPut, Units: []uint16{'x'}})
}

// slowGet: a helper that takes its time to read the clipboard.
type slowGet struct {
	streamer.SeatService
	began, go_ chan struct{}
}

func (s slowGet) ClipGet() ([]uint16, uint32, input.Result) {
	s.began <- struct{}{}
	<-s.go_
	return s.SeatService.ClipGet()
}

// The proof holds until the clipboard was really read, not only until it was asked for.
func TestAMemberWhoCopiesWhileAGuestsReadRunsEndsTheProof(t *testing.T) {
	slow := slowGet{began: make(chan struct{}, 1), go_: make(chan struct{})}
	r := newCrowd(t, func(c *streamer.Config) {
		was := c.SeatService
		c.SeatService = func(n uint16) streamer.SeatService { slow := slow; slow.SeatService = was(n); return slow }
	})
	m, g := r.comes(0, member), r.comes(1, guestFiles)
	for _, copies := range []bool{false, true} {
		time.Sleep(nobodyElse)
		n := g.send(input.Event{Kind: input.KindClipGet, CopyKey: g.copies()})
		select {
		case <-slow.began:
		case <-time.After(3 * time.Second):
			t.Fatal("the read did not begin")
		}
		if copies {
			m.copies()
		}
		slow.go_ <- struct{}{}
		g.has("the answer", func() bool { _, ok := g.acks[n]; return ok })
		if got := g.now().acks[n].N; (got == 0) != copies {
			t.Fatalf("a member copied meanwhile: %v; %d characters", copies, got)
		}
	}
}
