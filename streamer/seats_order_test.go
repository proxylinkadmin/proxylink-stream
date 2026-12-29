// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// The order in which what waited goes in, with the input loop.

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

const scShift = 0x2A

func downs(did []string, s string) (n int) {
	for _, d := range did {
		if d == s {
			n++
		}
	}
	return
}

// What waited does not go in after that person's end, release or let go.
func TestSeatsNothingThatWaitedGoesInAfterTheEnd(t *testing.T) {
	for name, end := range map[string]func(b *person){
		"X": func(b *person) { b.say(pcctl.TypeStop, []byte("tick taken back")) },
		"Z": func(b *person) { b.say(pcctl.TypeRelease, nil) },
		"L": func(b *person) { b.tag(pcctl.SeatLetGo, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newCrowd(t, nil)
			a := r.comes(0, "screen,input")
			bad := 0
			for i := 1; i <= 40; i++ {
				g := r.comes(uint16(i), "screen,input,guest")
				a.must(input.Applied, key(scShift, true))
				before := downs(r.did(), "key 30 false true")
				g.send(key(scB, true))
				time.Sleep(30 * time.Millisecond) // it waits
				end(g)
				a.send(key(scShift, false))
				time.Sleep(60 * time.Millisecond)
				if downs(r.did(), "key 30 false true") > before {
					bad++
				}
				if name != "X" {
					g.say(pcctl.TypeStop, []byte("x"))
				}
				g.has("the end", func() bool { return len(g.ended) > 0 })
			}
			if bad > 0 {
				t.Errorf("%d of 40: a letter went in after the end", bad)
			}
		})
	}
}

// ... nor once the console is gone, until the console's watcher ends the picture: whoever held Shift leaves then.
func TestSeatsNothingThatWaitedGoesInWithoutTheConsole(t *testing.T) {
	bad, ran := 0, 0
	for i := 0; i < 5; i++ {
		var away atomic.Bool
		r := newCrowdNow(t, func(c *streamer.Config) { c.HasConsole = func() bool { return !away.Load() } })
		a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
		a.must(input.Applied, key(scShift, true))
		b.send(key(scB, true))
		time.Sleep(50 * time.Millisecond) // it waits
		away.Store(true)
		a.tag(pcctl.TypeStop, []byte("left"))
		r.until("Shift is up", func() bool { return downs(r.l.did, "key 2a false false") > 0 })
		time.Sleep(60 * time.Millisecond)
		r.l.mu.Lock()
		if len(a.ended) > 0 { // their end alone, not the picture's
			ran++
		}
		r.l.mu.Unlock()
		bad += downs(r.did(), "key 30 false true")
	}
	if ran == 0 {
		t.Fatal("the picture always ended first: this tests nothing")
	}
	if bad > 0 {
		t.Fatalf("%d of 5: the letter went in", bad)
	}
}

// A click does not go in before the letter typed before it.
func TestSeatsAClickDoesNotOvertakeTheirLetter(t *testing.T) {
	r := newCrowd(t, nil)
	b := r.comes(0, "screen,input")
	bad := 0
	for i := 1; i <= 40; i++ {
		a := r.comes(uint16(i), "screen,input")
		a.must(input.Applied, key(scShift, true))
		n := len(r.did())
		b.send(key(scB, true))
		time.Sleep(30 * time.Millisecond)
		a.say(pcctl.TypeStop, []byte("left"))
		b.send(b.at(input.KindButton, true))
		b.send(b.at(input.KindButton, false))
		b.must(input.Applied, key(scB, false))
		a.has("the end", func() bool { return len(a.ended) > 0 })
		did := strings.Join(r.did()[n:], ", ")
		l, c := strings.Index(did, "key 30 false true"), strings.Index(did, "button 1 true")
		if c >= 0 && l > c {
			bad++
		}
		time.Sleep(20 * time.Millisecond)
	}
	if bad > 0 {
		t.Errorf("%d of 40: the click went in before the letter", bad)
	}
}

// ... and once the holder has left it is not refused for that letter either: the letter goes in first, at once.
func TestSeatsAClickRightAfterTheHolderLeftGoesInBehindTheLetter(t *testing.T) {
	r := newCrowd(t, nil)
	b := r.comes(0, "screen,input")
	for i := 1; i <= 40; i++ {
		a := r.comes(uint16(i), "screen,input")
		a.must(input.Applied, key(scShift, true))
		b.send(key(scB, true))
		time.Sleep(30 * time.Millisecond)
		a.say(pcctl.TypeStop, []byte("left"))
		r.until("Shift is up", func() bool { return downs(r.l.did, "key 2a false false") == i })
		b.must(input.Applied, b.at(input.KindButton, true))
		b.must(input.Applied, b.at(input.KindButton, false))
		b.must(input.Applied, key(scB, false))
		a.has("the end", func() bool { return len(a.ended) > 0 })
	}
}

// A guest's Ctrl that waits in the injector gives way to a member's letter, and the guest's A behind
// it is no letter. A member's Ctrl does not give way.
func TestSeatsAGuestsWaitGivesWayToAMember(t *testing.T) {
	r, w := newWaitCrowd(t, 3*time.Second)
	m, g := r.comes(0, "screen,input"), r.comes(1, "screen,input,guest")
	ctrl := g.send(key(scCtrl, true))
	r.waits(w)
	letter := g.send(key(scA, true))
	from := time.Now()
	m.must(input.Applied, key(scB, true))
	if d := time.Since(from); d > 200*time.Millisecond {
		t.Errorf("the member's letter was answered after %v", d)
	}
	g.has("the A's answer", func() bool { _, ok := g.acks[letter]; return ok })
	r.l.mu.Lock()
	c, a := result(g.acks[ctrl]), result(g.acks[letter])
	r.l.mu.Unlock()
	if c != input.Stopped || a == input.Applied {
		t.Errorf("the guest's Ctrl %s, A %s", c, a)
	}
	if s := r.typed(); s != "key 30 false true" {
		t.Fatalf("to Windows: %s", s)
	}
}

// ... but a wait that is over in a moment is let end.
func TestSeatsAGuestsShortWaitIsLetEnd(t *testing.T) {
	r, w := newWaitCrowd(t, 60*time.Millisecond)
	m, g := r.comes(0, "screen,input"), r.comes(1, "screen,input,guest")
	ctrl := g.send(key(scCtrl, true))
	r.waits(w)
	m.must(input.Applied, key(scB, true))
	g.has("the Ctrl's answer", func() bool { _, ok := g.acks[ctrl]; return ok })
	r.l.mu.Lock()
	c := result(g.acks[ctrl])
	r.l.mu.Unlock()
	if s := r.typed(); c != input.Applied || s != "key 1d false true, key 1d false false, key 30 false true" { // rule 7 takes it away
		t.Fatalf("the guest's Ctrl %s; to Windows: %s", c, s)
	}
}

func TestSeatsAMembersWaitGivesWayToNobody(t *testing.T) {
	r, w := newWaitCrowd(t, time.Second)
	m, o := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	m.send(key(scCtrl, true))
	r.waits(w)
	m.send(key(scA, true))
	m.send(key(scA, false))
	m.send(key(scCtrl, false))
	o.send(key(scB, true))
	r.until("everything", func() bool { return len(r.l.did) == 5 })
	if s := r.typed(); !strings.Contains(s, "key 1d false true") || !strings.Contains(s, "key 1e false true") ||
		strings.Index(s, "key 1d false true") > strings.Index(s, "key 1e false true") || strings.Index(s, "key 1e false true") > strings.Index(s, "key 1d false false") {
		t.Fatalf("to Windows: %s", s)
	}
}

// focus: what has the focus, set by the test.
type focus struct {
	mu    sync.Mutex
	is    keyfield.Field
	looks int
}

func (f *focus) looked() int           { f.mu.Lock(); defer f.mu.Unlock(); return f.looks }
func (f *focus) set(is keyfield.Field) { f.mu.Lock(); f.is = is; f.mu.Unlock() }
func (f *focus) Field() keyfield.Field { f.mu.Lock(); defer f.mu.Unlock(); f.looks++; return f.is }

// A letter meant for a password box waited, and meanwhile somebody moved the focus: a dot.
func TestSeatsALetterThatWaitedIsLoggedByTheStricterField(t *testing.T) {
	text := input.Event{Kind: input.KindText, Units: []uint16{'b'}}
	for _, c := range []struct {
		name     string
		at, then keyfield.Field
		late     bool
		res      input.Result
		want     keyfield.Field
		ev       input.Event
	}{
		{"password, then clear", keyfield.Secret, keyfield.Clear, false, input.Applied, keyfield.Secret, key(scB, true)},
		{"password, then clear, too late", keyfield.Secret, keyfield.Clear, true, input.Busy, keyfield.Secret, key(scB, true)},
		{"text", keyfield.Secret, keyfield.Clear, false, input.Applied, keyfield.Secret, text},
		{"clear, then password", keyfield.Clear, keyfield.Secret, false, input.Applied, keyfield.Secret, key(scB, true)},
		{"not known, then clear", keyfield.NotKnown, keyfield.Clear, false, input.Applied, keyfield.NotKnown, key(scB, true)},
		{"clear all along", keyfield.Clear, keyfield.Clear, false, input.Applied, keyfield.Clear, key(scB, true)},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &focus{is: c.at}
			r := newCrowd(t, func(cfg *streamer.Config) { cfg.KeyField = f })
			a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
			a.must(input.Applied, key(scShift, true))
			looks := f.looked()
			n := b.send(c.ev)
			r.until("the look at its arrival", func() bool { return f.looked() > looks }) // then it waits
			f.set(c.then)                                                                 // a clicked elsewhere
			if !c.late {                                                                  // else Shift stays down until the letter was refused
				a.send(key(scShift, false))
			}
			b.has("the answer", func() bool { _, ok := b.acks[n]; return ok })
			r.l.mu.Lock()
			got, field := keyfield.Split(b.acks[n])
			r.l.mu.Unlock()
			if got.Result != c.res || field != c.want {
				t.Fatalf("%s, %s; want %s, %s", got.Result, field, c.res, c.want)
			}
		})
	}
}
