// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/keyprobe"
)

// The PC half of the key log's password rule: the field of the focused element, looked at BEFORE
// the key goes in, in two high bits of every key and text ack (package keyfield).

type fakeProbe struct {
	mu     sync.Mutex
	answer keyfield.Field
	inj    *recInj
	asked  []int // how many injector calls had been made when each question came
}

func (f *fakeProbe) set(a keyfield.Field) { f.mu.Lock(); f.answer = a; f.mu.Unlock() }
func (f *fakeProbe) Field() keyfield.Field {
	f.inj.mu.Lock()
	n := len(f.inj.calls)
	f.inj.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, n)
	return f.answer
}

func (r *loopRig) fwd(t *testing.T, e input.Event) []byte {
	t.Helper()
	ch, msg := r.seal.Seal(e)
	fwd, _, _, res := r.gate.Check(ch, msg, time.Now())
	if fwd == nil {
		t.Fatalf("gate: %v", res)
	}
	return fwd
}

func (r *loopRig) inAcks() []input.Ack {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []input.Ack
	for _, a := range r.acks {
		if a.Ch == input.ChanIn {
			out = append(out, a)
		}
	}
	return out
}

func (r *loopRig) waitAcks(t *testing.T, n int) []input.Ack {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a := r.inAcks(); len(a) >= n {
			return a
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("got %d acks, want %d", len(r.inAcks()), n)
	return nil
}

func key(scan uint16, down bool) input.Event {
	e := input.Event{Kind: input.KindKey, Scan: scan, Down: down}
	if down {
		e.Flags = input.FlagDown
	}
	return e
}

// A password login with key rollover: H and Enter go down in the password box, the focus
// leaves, H and Enter come up "not a password field" by the look. The PC itself keeps them Secret,
// and a later key in the clear field is Clear. The question is asked before each key is injected.
func TestKeyAcksCarryTheFieldAndRolloverStaysSecret(t *testing.T) {
	r := newLoopRig(t)
	fp := &fakeProbe{inj: r.inj}
	r.x.a.cfg.KeyField = fp
	go r.x.inputLoop(320, 180, r.done)
	defer func() { r.x.cancel(nil); <-r.done }()

	fp.set(keyfield.Secret)
	r.x.inputCh <- inNow(r.fwd(t, key(0x23, true))) // H down
	r.x.inputCh <- inNow(r.fwd(t, key(0x1C, true))) // Enter down
	r.waitAcks(t, 2)
	fp.set(keyfield.Clear)
	r.x.inputCh <- inNow(r.fwd(t, key(0x23, false))) // H up
	r.x.inputCh <- inNow(r.fwd(t, key(0x1C, false))) // Enter up
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))  // A down
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindText, Units: utf16.Encode([]rune("ab"))}))
	r.waitAcks(t, 6)
	fp.set(keyfield.NotKnown)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, false))) // A up, the look failed: NotKnown beats Clear
	acks := r.waitAcks(t, 7)

	want := []keyfield.Field{keyfield.Secret, keyfield.Secret, keyfield.Secret, keyfield.Secret, keyfield.Clear, keyfield.Clear, keyfield.NotKnown}
	for i, a := range acks[:7] {
		plain, f := keyfield.Split(a)
		if f != want[i] || plain.Result != input.Applied {
			t.Fatalf("ack %d: field %v result %v (raw 0x%02x), want %v applied", i, f, plain.Result, byte(a.Result), want[i])
		}
	}
	// a Secret ack sets BOTH bits (Checked | Password), as the requirement says
	if byte(acks[0].Result)&keyfield.Mask != keyfield.Mask {
		t.Fatalf("password ack bits 0x%02x", byte(acks[0].Result))
	}
	fp.mu.Lock()
	asked := append([]int(nil), fp.asked...)
	fp.mu.Unlock()
	if len(asked) != 8 {
		t.Fatalf("asked %d times, want once per key and twice per text message", len(asked))
	}
	// asked before each message was injected: the i-th question saw only the earlier keys applied
	// (recInj records keys, not text: the A up's question sees the five keys before it)
	for i, n := range []int{0, 1, 2, 3, 4, 5, 5, 5} {
		if asked[i] != n {
			t.Fatalf("question %d came after %d injector calls, want %d: not before the key went in (%v)", i, asked[i], n, asked)
		}
	}
}

// Pointer messages never ask; with no probe, no bit at all.
func TestOnlyKeysAndTextAsk(t *testing.T) {
	r := newLoopRig(t)
	fp := &fakeProbe{inj: r.inj, answer: keyfield.Secret}
	r.x.a.cfg.KeyField = fp
	go r.x.inputLoop(320, 180, r.done)
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindButton, Button: input.BtnLeft, Down: true, X: 1, Y: 1}))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindWheel, DY: 120, X: 1, Y: 1}))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindRelease}))
	acks := r.waitAcks(t, 3)
	r.x.cancel(nil)
	<-r.done
	for _, a := range acks {
		if byte(a.Result)&keyfield.Mask != 0 {
			t.Fatalf("a pointer or release ack carries a field: 0x%02x", byte(a.Result))
		}
	}
	if len(fp.asked) != 0 {
		t.Fatalf("asked %d times for pointer messages", len(fp.asked))
	}

	r2 := newLoopRig(t) // no KeyField
	go r2.x.inputLoop(320, 180, r2.done)
	r2.x.inputCh <- inNow(r2.fwd(t, key(0x1E, true)))
	a := r2.waitAcks(t, 1)
	r2.x.cancel(nil)
	<-r2.done
	if byte(a[0].Result)&keyfield.Mask != 0 || a[0].Result != input.Applied {
		t.Fatalf("no probe, yet 0x%02x", byte(a[0].Result))
	}
}

type secureInj struct{ recInj }

func (s *secureInj) Desktop() string { return "Winlogon" }

// The secure desktop (sign-in, UAC, lock) where this build types nothing: nothing is typed there,
// the probe is not asked, and every key or text there is a password field (the key log's
// rule b: a dot, never the key), refused or not.
func TestTheSecureDesktopIsAlwaysAPasswordField(t *testing.T) {
	r := newLoopRig(t)
	si := &secureInj{}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return si, nil }
	fp := &fakeProbe{inj: &si.recInj, answer: keyfield.Clear}
	r.x.a.cfg.KeyField = fp
	go r.x.inputLoop(320, 180, r.done)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindText, Units: []uint16{'x'}}))
	acks := r.waitAcks(t, 2)
	r.x.cancel(nil)
	<-r.done
	for _, a := range acks {
		plain, f := keyfield.Split(a)
		if f != keyfield.Secret || plain.Result != input.SecureDesktop {
			t.Fatalf("secure desktop: %v %v", plain.Result, f)
		}
	}
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if len(fp.asked) != 0 {
		t.Fatalf("the probe was asked on the secure desktop %d times", len(fp.asked))
	}
}

// The real probe in the loop, with a look slower than the limit: the key is still injected, at
// once after the limit, with no bit; and a key that comes while that look is still running gets no
// bit without waiting.
func TestASlowLookNeverHoldsTheKey(t *testing.T) {
	r := newLoopRig(t)
	release := make(chan struct{})
	var block atomic.Bool
	p := keyprobe.New(func() (keyprobe.Reader, func(), error) {
		return func() keyfield.Field {
			if block.Load() {
				<-release
			}
			return keyfield.Clear
		}, nil, nil
	}, 20*time.Millisecond)
	defer p.Close()
	defer close(release)
	for i := 0; p.Field() != keyfield.Clear; i++ { // the probe's thread is up and idle
		if i > 200 {
			t.Fatal("the probe never answered")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the thread is back at its receive after the warm-up's reply
	busy0 := p.C.Busy.Load()
	block.Store(true)
	r.x.a.cfg.KeyField = p
	go r.x.inputLoop(320, 180, r.done)
	t0 := time.Now()
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, false)))
	acks := r.waitAcks(t, 2)
	d := time.Since(t0)
	r.x.cancel(nil)
	<-r.done
	if d > 500*time.Millisecond {
		t.Fatalf("two keys took %v behind a stuck look", d)
	}
	for _, a := range acks {
		plain, f := keyfield.Split(a)
		if f != keyfield.NotKnown || plain.Result != input.Applied {
			t.Fatalf("slow look: %v %v", plain.Result, f)
		}
	}
	if r.inj.Downs() != 1 {
		t.Fatal("the key was not injected")
	}
	if p.C.TimedOut.Load() != 1 || p.C.Busy.Load()-busy0 != 1 {
		t.Fatalf("timed out %d, busy %d", p.C.TimedOut.Load(), p.C.Busy.Load())
	}
}

// The PC's own releases: held_30s carries the field of the key's down; a release of everything
// carries none and forgets every key.
func TestReleaseNotesCarryTheDownsField(t *testing.T) {
	var tr keyprobe.Tracker
	k := input.Key{Scan: 0x24}
	tr.Key(k, true, keyfield.Secret)
	n := noteField(&tr, input.ReleaseAck(input.ReasonHeld30s, &k))
	if a, f := keyfield.Split(n); f != keyfield.Secret || byte(a.Result) != input.ReasonHeld30s {
		t.Fatalf("held_30s of a password key: %v %v", a.Result, f)
	}
	n = noteField(&tr, input.ReleaseAck(input.ReasonHeld30s, &k)) // its down is forgotten now
	if _, f := keyfield.Split(n); f != keyfield.NotKnown {
		t.Fatalf("a second release: %v", f)
	}
	kx := input.Key{Scan: 0x1D, Ext: true}
	tr.Key(kx, true, keyfield.Clear)
	if _, f := keyfield.Split(noteField(&tr, input.ReleaseAck(input.ReasonHeld30s, &kx))); f != keyfield.Clear {
		t.Fatalf("extended key: %v", f)
	}
	tr.Key(k, true, keyfield.Secret)
	if _, f := keyfield.Split(noteField(&tr, input.ReleaseAck(input.ReasonDesktopChange, nil))); f != keyfield.NotKnown || tr.Held() != 0 {
		t.Fatalf("release-all: %v, held %d", f, tr.Held())
	}
	plain := input.Ack{Ch: input.ChanIn, Seq: 4, Result: input.Applied}
	if noteField(&tr, plain) != plain {
		t.Fatal("an ordinary ack was changed")
	}
}
