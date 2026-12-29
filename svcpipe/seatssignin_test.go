// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"testing"
	"time"
)

// signInPlat: nobody is signed in yet.
type signInPlat struct {
	crowdPlat
	nobody bool
	tries  int
}

func (p *signInPlat) ShowNotice(en, el, mark string) (string, error) {
	if p.nobody {
		return "no_user", nil
	}
	return p.crowdPlat.ShowNotice(en, el, mark)
}

func (p *signInPlat) ChangeNotice(n Notice) (string, error) {
	p.tries++
	if p.nobody {
		p.standing = nil
		return "no_user", nil
	}
	return p.crowdPlat.ChangeNotice(n)
}

// Two came in at the sign-in screen. Once somebody signs in, the next renewal shows the notice:
// open, with both names, once.
func TestSeatsTheNoticeComesOnceSomebodySignedIn(t *testing.T) {
	r := newCrowd(t)
	p := &signInPlat{nobody: true}
	r.s.P = p
	a, b := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4)
	r.want("the first one", a.start(), "no_user")
	r.want("the second one", b.start(), "no_user")
	r.clock = r.clock.Add(3 * time.Minute)
	r.want("a renewal, still nobody", a.renew().String(), "applied")
	r.want("nothing stands", p.standing == nil, true)
	p.nobody = false
	r.want("the next renewal", b.renew().String(), "applied")
	if p.standing == nil {
		t.Fatal("no notice, and somebody is signed in")
	}
	r.want("both names", p.standing.MarkEN, "ProxyLink · 2 people")
	r.want("open", p.standing.Open, opens(2))
	r.want("not as if somebody left", p.standing.Left, false)
	n := p.tries
	r.want("one more renewal", a.renew().String(), "applied")
	r.want("draws nothing", p.tries, n)
}

// Somebody who is alone, a guest or a member, came
// in at the sign-in screen. Once somebody signs in, the next renewal names them: once, and open.
func TestSomebodyAloneIsNamedOnceSomebodySignedIn(t *testing.T) {
	for _, c := range []struct{ name, rights, mark string }{
		{"a guest", "screen,input,guest", "ProxyLink · Guest"},
		{"a guest who watches", "screen,guest", "ProxyLink · Guest"},
		{"a member", all4, NoticeMark("Nikos P.")},
		{"a member who watches", "screen", NoticeMark("Nikos P.")},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newCrowd(t)
			p := &signInPlat{nobody: true}
			r.s.P = p
			a := r.soul(0, "Nikos P.", c.rights)
			r.want("the start", a.start(), "no_user")
			for range 2 {
				r.clock = r.clock.Add(30 * time.Second)
				r.want("a renewal, still nobody", a.renew().String(), "applied")
				r.want("nothing stands", p.standing == nil, true)
			}
			p.nobody = false
			r.want("the next renewal", a.renew().String(), "applied")
			if p.standing == nil {
				t.Fatal("no notice, and somebody is signed in")
			}
			r.want("the mark", p.standing.MarkEN, c.mark)
			r.want("open", p.standing.Open > 0, true)
			// the same words as if somebody had been signed in from the start
			q := newCrowd(t)
			q.want("started later", q.soul(0, "Nikos P.", c.rights).start(), "shown")
			r.want("the words", p.standing.EN+p.standing.EL, q.pl.standing.EN+q.pl.standing.EL)
			n, tries := len(p.notices), p.tries
			for range 3 {
				r.clock = r.clock.Add(30 * time.Second)
				r.want("one more renewal", a.renew().String(), "applied")
			}
			r.want("draws nothing", len(p.notices)+p.tries, n+tries)
		})
	}
}

// ... and a member alone whose notice stood from the start is what they always were: one notice, whatever renews.
func TestAMemberAloneIsShownOnce(t *testing.T) {
	r := newCrowd(t)
	a := r.soul(0, "Nikos P.", all4)
	r.want("the start", a.start(), "shown")
	for range 4 {
		r.clock = r.clock.Add(30 * time.Second)
		r.want("a renewal", a.renew().String(), "applied")
	}
	r.want("notices, changes", []int{len(r.pl.notices), len(r.pl.changes)}, []int{1, 0})
}

// Somebody joins after the sign-in: their notice names everybody, and no later renewal opens it again.
func TestSeatsWhoJoinsAfterTheSignInIsTheNoticeForAll(t *testing.T) {
	r := newCrowd(t)
	p := &signInPlat{nobody: true}
	r.s.P = p
	a, b := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4)
	r.want("the first one", a.start(), "no_user")
	p.nobody = false
	r.want("the second one", b.start(), "shown")
	r.want("both names", p.standing.MarkEN, "ProxyLink · 2 people")
	n := p.tries
	r.want("a renewal", a.renew().String(), "applied")
	r.want("the other one's", b.renew().String(), "applied")
	r.want("draws nothing", p.tries, n)
}
