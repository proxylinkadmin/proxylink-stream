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
const scC = 0x2E

// units: how much text the PC gave for a get. k = 0: the button.
func (p *person) units(k uint64) uint16 {
	p.r.t.Helper()
	p.must(input.Applied, input.Event{Kind: input.KindClipGet, CopyKey: k})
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
	time.Sleep(30 * time.Millisecond) // the cap of gets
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
	time.Sleep(input.MemberStill + 100*time.Millisecond)
	g.reads("beside a member who does nothing", g.copies(), true)
	k := g.copies()
	m.must(input.Applied, m.at(input.KindButton, true)) // a program's own Copy button, with the mouse
	m.must(input.Applied, m.at(input.KindButton, false))
	g.reads("a member clicked since", k, false)
	time.Sleep(input.MemberStill + 100*time.Millisecond)
	k = g.copies()
	r.comes(2, member)
	g.reads("somebody came in since", k, false)
}

func TestTheButtonGivesAGuestOnlyWhatIsNew(t *testing.T) {
	r := newCrowd(t, nil)
	g := r.comes(0, guestFiles)
	g.reads("what was there before them", 0, false)
	r.lands()
	g.reads("what is new", 0, true)
	m := r.comes(1, member)
	r.lands()
	g.reads("beside somebody", 0, false)
	m.reads("a member's button", 0, true)
	m.copies()
	m.tag(pcctl.TypeStop, []byte("left"))
	m.has("its end", func() bool { return len(m.ended) == 1 })
	g.reads("what the member left there", 0, false)
	time.Sleep(time.Second)
	r.lands() // their program was slow
	g.reads("... or what came just after", 0, false)
	time.Sleep(3500 * time.Millisecond)
	g.reads("still theirs", 0, false)
	r.lands()
	g.reads("then what is new", 0, true)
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

func (s slowGet) ClipGet() ([]uint16, input.Result) {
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
		time.Sleep(input.MemberStill + 100*time.Millisecond)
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
