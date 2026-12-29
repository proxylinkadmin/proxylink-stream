// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// Several people, and an injector that waits before one person's Ctrl (Windows 11's Notepad behind a text): what
// belongs to that person's message must not be another one's.

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// waitTape waits before the next Ctrl that goes down, for most, and asks as the real one does (input.Waiter).
type waitTape struct {
	*tapeInj
	over, letGo func() bool
	most        time.Duration
	waiting     atomic.Bool
	enough      atomic.Bool // the test ends the wait
}

func (w *waitTape) WaitsUntil(over, letGo func() bool) { w.over, w.letGo = over, letGo }

func (w *waitTape) Key(s uint16, e, d bool) error {
	if s == scCtrl && d {
		w.waiting.Store(true)
		defer w.waiting.Store(false)
		for end := time.Now().Add(w.most); ; time.Sleep(20 * time.Millisecond) {
			if w.over() || w.letGo() {
				return input.ErrCut
			}
			if time.Now().After(end) || w.enough.Load() {
				break
			}
		}
	}
	return w.tapeInj.Key(s, e, d)
}

func newWaitCrowd(t *testing.T, most time.Duration) (*crowdRig, *waitTape) {
	var w *waitTape
	r := newCrowd(t, func(c *streamer.Config) {
		open := c.NewInjector
		c.NewInjector = func() (input.Injector, error) {
			i, err := open()
			w.tapeInj = i.(*tapeInj)
			return w, err
		}
		w = &waitTape{most: most}
	})
	return r, w
}

func (r *crowdRig) waits(w *waitTape) {
	r.t.Helper()
	r.until("the wait", func() bool { return w.waiting.Load() })
}

func (r *crowdRig) typed() string { return strings.Join(r.did(), ", ") }

const (
	scX          = 0x2D
	xDown, xUp   = "key 2d false true", "key 2d false false"
	theShortcut  = "key 1d false true, key 1e false true"
	releaseFirst = xDown + ", " + xUp + ", " + theShortcut
)

// One person's letting go, in every way there is, does not end another one's wait. What they hold comes up in the
// middle of it, and the shortcut arrives whole.
func TestSeatsAnothersReleaseDoesNotCutAShortcut(t *testing.T) {
	for name, end := range map[string]func(b *person){
		"their page's release":    func(b *person) { b.send(input.Event{Kind: input.KindRelease}) },
		"the server lets them go": func(b *person) { b.tag(pcctl.SeatLetGo, nil) },
		"no more input for them":  func(b *person) { b.say(pcctl.TypeRelease, nil) },
		"their end":               func(b *person) { b.say(pcctl.TypeStop, []byte("left")) },
	} {
		for _, first := range []bool{false, true} { // who lets go is the first person, or the one who joined
			t.Run(fmt.Sprintf("%s, first=%v", name, first), func(t *testing.T) {
				end := end // the subtests run at the same time
				r, w := newWaitCrowd(t, time.Minute)
				a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
				if first {
					a, b = b, a
					if name == "their end" { // the first person's end is wrapped while others stay
						end = func(b *person) { b.tag(pcctl.TypeStop, []byte("left")) }
					}
				}
				b.must(input.Applied, key(scX, true))
				a.send(key(scCtrl, true))
				r.waits(w)
				a.send(key(scA, true))
				end(b)
				r.until("what they held comes up", func() bool { return len(r.l.did) > 1 })
				if !w.waiting.Load() || r.typed() != xDown+", "+xUp {
					t.Fatalf("waiting %v: %s", w.waiting.Load(), r.typed())
				}
				w.enough.Store(true)
				r.until("the shortcut", func() bool { return len(r.l.did) == 4 })
				if s := r.typed(); s != releaseFirst {
					t.Fatalf("to Windows: %s", s)
				}
			})
		}
	}
}

// Their own does, and only their shortcut is refused: what the other one typed meanwhile goes in.
func TestSeatsTheirOwnReleaseCutsTheirShortcut(t *testing.T) {
	for _, n := range []int{0, 1} {
		t.Run(fmt.Sprintf("seat %d", n), func(t *testing.T) {
			r, w := newWaitCrowd(t, 20*time.Second)
			all := []*person{r.comes(0, "screen,input"), r.comes(1, "screen,input")}
			a, b := all[n], all[1-n]
			a.send(key(scCtrl, true))
			r.waits(w)
			letter := a.send(key(scA, true))
			down := b.send(key(scB, true))
			up := b.send(key(scB, false))
			time.Sleep(100 * time.Millisecond)
			if !w.waiting.Load() {
				t.Fatal("the other one's letter ended the wait")
			}
			from := time.Now()
			a.send(input.Event{Kind: input.KindRelease})
			after := a.send(key(scX, true))
			a.has("what came after it", func() bool { _, ok := a.acks[after]; return ok })
			b.has("the letter", func() bool { _, ok := b.acks[up]; return ok })
			if d := time.Since(from); d > 2*time.Second {
				t.Errorf("it took %v", d)
			}
			r.l.mu.Lock()
			res := []input.Result{result(a.acks[1]), result(a.acks[letter]), result(a.acks[after]), result(b.acks[down]), result(b.acks[up])}
			r.l.mu.Unlock()
			if fmt.Sprint(res) != fmt.Sprint([]input.Result{input.Stopped, input.Stopped, input.Applied, input.Applied, input.Applied}) {
				t.Fatalf("answers %v", res)
			}
			if s := r.typed(); strings.Contains(s, "key 1d false true") || strings.Contains(s, "key 1e") {
				t.Fatalf("to Windows: %s", s)
			}
		})
	}
}

// What two people type while a third one's Ctrl waits came at a person's pace: each has their own cap, by the time
// it came. Nothing is refused, and each one's order is kept.
func TestSeatsWhatOthersTypeDuringAWaitIsNoFlood(t *testing.T) {
	r, w := newWaitCrowd(t, time.Minute)
	a, b, c := r.comes(0, "screen,input"), r.comes(1, "screen,input"), r.comes(2, "screen,input")
	a.send(key(scCtrl, true))
	r.waits(w)
	a.send(key(scCtrl, false))
	last := map[*person]uint64{}
	for i := 0; i < 32; i++ {
		for p, k := range map[*person]uint16{b: scB, c: scX} {
			p.send(key(k, true))
			last[p] = p.send(key(k, false))
		}
		time.Sleep(125 * time.Millisecond)
	}
	if !w.waiting.Load() {
		t.Fatal("the wait was over before the last of them: this tests nothing")
	}
	w.enough.Store(true)
	for p, n := range last {
		p.has("every answer", func() bool { return len(p.acks) == int(n) })
		r.l.mu.Lock()
		for s, a := range p.acks {
			if result(a) != input.Applied {
				t.Errorf("seat %d, message %d: %s", p.n, s, result(a))
			}
		}
		r.l.mu.Unlock()
	}
	if n := len(r.did()); n != 2+4*32 {
		t.Fatalf("%d reached Windows", n)
	}
}

// A letter waits for somebody's Shift, and that person's Ctrl waits inside the injector for longer than any letter
// waits: that time does not count, and the letter goes in once both are up.
func TestSeatsAWaitIsNotCountedAsWaitingForAKey(t *testing.T) {
	r, w := newWaitCrowd(t, input.PauseMost+input.KeyWait+500*time.Millisecond)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	a.must(input.Applied, key(0x2A, true))
	letter := b.send(key(scB, true))
	time.Sleep(50 * time.Millisecond)
	a.send(key(scCtrl, true))
	r.waits(w)
	a.send(key(scCtrl, false))
	a.send(key(0x2A, false))
	b.has("the letter's answer", func() bool { _, ok := b.acks[letter]; return ok })
	r.l.mu.Lock()
	res := result(b.acks[letter])
	r.l.mu.Unlock()
	if res != input.Applied {
		t.Fatalf("the letter: %s\n%s", res, r.l.text())
	}
}

// A full queue keeps places for what lets a key go, each person's own.
func TestSeatsAFullQueueStillTakesTheirKeyUp(t *testing.T) {
	r, w := newWaitCrowd(t, 3*time.Second)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	b.must(input.Applied, key(scX, true))
	a.send(key(scCtrl, true))
	r.waits(w)
	for i := 0; i < 1100; i++ {
		b.send(key(scB, true))
	}
	up := b.send(key(scX, false))
	mine := a.send(key(scCtrl, false))
	b.has("the key-up's answer", func() bool { _, ok := b.acks[up]; return ok })
	a.has("the other one's", func() bool { _, ok := a.acks[mine]; return ok })
	if !strings.Contains(r.typed(), xUp) {
		t.Fatal("x stays down")
	}
}

// The whole shortcut stood behind the other one's Shift. The Ctrl goes in when that comes up, waits in the injector
// and is cut by their own release: the letter behind it, which waited in the rules, is refused too.
func TestSeatsACutShortcutThatWaitedForAShift(t *testing.T) {
	r, w := newWaitCrowd(t, 20*time.Second)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	b.must(input.Applied, key(0x2A, true))
	ctrl := a.send(key(scCtrl, true))
	letter := a.send(key(scA, true))
	time.Sleep(50 * time.Millisecond)
	b.send(key(0x2A, false))
	r.waits(w)
	a.send(input.Event{Kind: input.KindRelease})
	after := a.send(key(scX, true))
	a.has("what came after it", func() bool { _, ok := a.acks[after]; return ok })
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if result(a.acks[ctrl]) != input.Stopped || result(a.acks[letter]) == input.Applied || result(a.acks[after]) != input.Applied {
		t.Fatalf("answers %s, %s, %s", result(a.acks[ctrl]), result(a.acks[letter]), result(a.acks[after]))
	}
	if s := strings.Join(r.l.did, ", "); strings.Contains(s, "key 1e") || strings.Contains(s, "key 1d") {
		t.Fatalf("to Windows: %s", s)
	}
}

// What one person's messages were answered goes out while another one's Ctrl waits, not after it (measured:
// a member's answers came 1.4 s late behind a guest's text).
func TestSeatsAnswersDoNotWaitForAnothersWait(t *testing.T) {
	r, w := newWaitCrowd(t, time.Minute)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	a.must(input.Applied, key(0x2A, true))
	b.send(key(scCtrl, true)) // behind that Shift
	time.Sleep(50 * time.Millisecond)
	up := a.send(key(0x2A, false)) // lets it in, in the same step
	r.waits(w)
	a.has("the answer to the Shift-up", func() bool { _, ok := a.acks[up]; return ok })
	if !w.waiting.Load() {
		t.Fatal("the wait was over: this tests nothing")
	}
	w.enough.Store(true)
}
