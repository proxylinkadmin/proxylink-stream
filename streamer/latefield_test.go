// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
)

// padInj: the input loop with Windows 11's Notepad behind it. input.Late decides as on Windows; the field is
// the test's.
type padInj struct {
	recInj
	input.Late
	pad sync.Mutex
	// the test's, under pad
	focus uintptr
	dead  bool        // the field does not answer
	asks  func(n int) // called at the field's n-th question, may change the others
	asked int
	text  string // what the field holds
	other string // what went out as keys
}

func (p *padInj) Key(s uint16, e, d bool) error {
	p.Acts(20 * time.Millisecond)
	return p.recInj.Key(s, e, d)
}
func (p *padInj) Text(u []uint16) error { return p.Type(p, u) }
func (p *padInj) Step(f func())         { p.pad.Lock(); defer p.pad.Unlock(); f() }
func (p *padInj) Here() bool            { return true }
func (p *padInj) Focus() uintptr        { return p.focus }
func (p *padInj) ReadOnly(uintptr) bool { return false }
func (p *padInj) Answers(_ uintptr, within time.Duration) bool {
	p.asked++
	if p.asks != nil {
		p.asks(p.asked)
	}
	if p.dead {
		time.Sleep(within)
	}
	return !p.dead
}
func (p *padInj) Put(_ uintptr, u []uint16, _ time.Duration) bool {
	p.text += string(utf16.Decode(u))
	return true
}
func (p *padInj) Keys(u []uint16) error {
	p.Step(func() { p.other += string(utf16.Decode(u)) })
	return nil
}
func (p *padInj) holds() (text, other string) {
	p.pad.Lock()
	defer p.pad.Unlock()
	return p.text, p.other
}

type padRig struct {
	*loopRig
	inj *padInj
	t   *testing.T
}

func newPadRig(t *testing.T, set func(p *padInj)) *padRig {
	r := &padRig{loopRig: newLoopRig(t), inj: &padInj{focus: 1}, t: t}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return r.inj, nil }
	r.x.lateCh = make(chan queued, 256)
	if set != nil {
		set(r.inj)
	}
	return r
}

func (r *padRig) run() {
	go r.x.inputLoop(320, 180, r.done)
	r.t.Cleanup(func() { r.x.cancel(nil); <-r.done })
}

func (r *padRig) send(e input.Event) { r.x.first().takeInput(r.fwd(r.t, e), true) }

// typed: a text as the page sends it, 256 units a message, all at once.
func (r *padRig) typed(s string) {
	for u := utf16.Encode([]rune(s)); len(u) > 0; {
		k := min(len(u), input.MaxTextUnits)
		r.send(input.Event{Kind: input.KindText, Units: u[:k]})
		u = u[k:]
	}
}

func words(acks []input.Ack) string {
	var out []string
	for _, a := range acks {
		out = append(out, a.Result.String())
	}
	return strings.Join(out, " ")
}

// long: n different units.
func long(n int) string {
	s := ""
	for i := 0; len(s) < n; i++ {
		s += fmt.Sprintf("%04d ", i)
	}
	return s[:n]
}

// The page lets go right behind a text (the technician left the window while a key was
// held). The field is well: all of the text goes in, also right behind a key.
func TestAReleaseBehindATextLeavesTheText(t *testing.T) {
	for _, key1 := range []bool{false, true} {
		r := newPadRig(t, nil)
		want := long(1992) // 8 messages
		n := 9
		if key1 {
			r.send(key(scanA, true))
			n++
		}
		r.typed(want)
		r.send(input.Event{Kind: input.KindRelease})
		if r.x.first().pageLetGo.Load() == 0 {
			t.Fatal("the release is not seen: this tests nothing")
		}
		r.run()
		acks := r.waitAcks(t, n)
		if text, _ := r.inj.holds(); text != want || r.results()[input.Applied] != n {
			t.Errorf("key before %v: %d of %d characters, answers: %s", key1, len(text), len(want), words(acks))
		}
	}
}

// A field that does not answer: there the release ends the wait at once.
func TestAReleaseEndsTheWaitForADeadField(t *testing.T) {
	r := newPadRig(t, func(p *padInj) { p.dead = true })
	r.send(key(scanA, true))
	r.typed("ab")
	r.send(input.Event{Kind: input.KindRelease})
	began := time.Now()
	r.run()
	acks := r.waitAcks(t, 3)
	if d := time.Since(began); words(acks) != "applied stopped applied" || d > time.Second {
		t.Errorf("%s after %v", words(acks), d)
	}
}

// 2,000 characters are 8 messages. A field that does not answer is waited for once and
// not 8 times: the key behind them goes out.
func TestADeadFieldIsWaitedForOnce(t *testing.T) {
	r := newPadRig(t, func(p *padInj) { p.dead = true })
	r.typed(long(1992))
	r.send(key(scanA, true))
	began := time.Now()
	r.run()
	r.until(5*time.Second, func() bool { return r.inj.Downs() == 1 })
	if d := time.Since(began); d > 3500*time.Millisecond {
		t.Errorf("the key went out after %v", d)
	}
	acks := r.waitAcks(t, 9)
	if w := words(acks); w != strings.Repeat("inject_failed ", 8)+"applied" {
		t.Errorf("answers: %s", w)
	}
	for i, a := range acks[:8] {
		if want := uint16(2 * min(256, 1992-256*i)); a.N != 0 || a.Of != want {
			t.Errorf("message %d: %d of %d, want 0 of %d", i, a.N, a.Of, want)
		}
	}
}

func (r *padRig) until(most time.Duration, f func() bool) {
	r.t.Helper()
	for end := time.Now().Add(most); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("not within %v", most)
		}
	}
}

// The field answers again right after it was given up: nothing more of that text goes in, also what came only
// then. What the technician types after it does.
func TestNoTextWithAHole(t *testing.T) {
	r := newPadRig(t, func(p *padInj) { p.dead = true })
	s := long(1992)
	r.typed(s[:3*256])
	r.run()
	r.until(5*time.Second, func() bool { return len(r.inAcks()) >= 1 })
	r.inj.Step(func() { r.inj.dead = false })
	r.waitAcks(t, 3)
	r.x.first().takeInput(r.fwd(t, input.Event{Kind: input.KindMove, Gen: 1, X: 1, Y: 1}), true)
	r.typed(s[3*256:])
	r.waitAcks(t, 8)
	if text, _ := r.inj.holds(); text != "" {
		t.Errorf("the field has %d characters of it", len(text))
	}
	r.typed("again")
	acks := r.waitAcks(t, 9)
	if text, _ := r.inj.holds(); text != "again" || acks[8].Result != input.Applied {
		t.Errorf("the field has %d characters, answers: %s", len(text), words(acks))
	}
}

// A privacy rule: Notepad has the keyboard, the technician clicks into a password box and a text
// comes right behind. The field is asked before the text and again after it, and the stricter answer counts:
// the key log gets dots. In the other direction too.
func TestATextThatWaitedIsLoggedByTheStricterField(t *testing.T) {
	for name, c := range map[string]struct{ before, after, want keyfield.Field }{
		"into a password box":   {keyfield.Clear, keyfield.Secret, keyfield.Secret},
		"out of a password box": {keyfield.Secret, keyfield.Clear, keyfield.Secret},
		"not known after it":    {keyfield.Clear, keyfield.NotKnown, keyfield.NotKnown},
		"clear all the time":    {keyfield.Clear, keyfield.Clear, keyfield.Clear},
	} {
		r := newPadRig(t, nil)
		fp := &fakeProbe{inj: &r.inj.recInj, answer: c.before}
		r.inj.asks = func(int) { fp.set(c.after) } // the click arrives while the text waits
		r.x.a.cfg.KeyField = fp
		r.typed("secret")
		r.run()
		plain, f := keyfield.Split(r.waitAcks(t, 1)[0])
		if f != c.want || plain.Result != input.Applied {
			t.Errorf("%s: field %v, result %v, want %v", name, f, plain.Result, c.want)
		}
	}
}
