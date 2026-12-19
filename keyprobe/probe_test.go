// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package keyprobe

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
)

func fixed(f keyfield.Field) Start {
	return func() (Reader, func(), error) { return func() keyfield.Field { return f }, nil, nil }
}

func waitIdle(t *testing.T, p *Probe) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case p.req <- make(chan keyfield.Field, 1): // the goroutine is idle (and answers into nowhere)
			time.Sleep(time.Millisecond)
			return
		default:
			time.Sleep(time.Millisecond)
		}
	}
	t.Fatal("the probe never became idle")
}

// ask: Field, asked again when it found the probe's thread not yet back from the previous look
// (the microseconds between its reply and its next receive: in the worker such a key gets no bit).
func ask(t *testing.T, p *Probe) keyfield.Field {
	t.Helper()
	for i := 0; i < 1000; i++ {
		b := p.C.Busy.Load()
		f := p.Field()
		if p.C.Busy.Load() == b {
			return f
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the probe stayed busy")
	return 0
}

func TestAnswersPassThrough(t *testing.T) {
	for _, f := range []keyfield.Field{keyfield.Clear, keyfield.Secret, keyfield.NotKnown} {
		p := New(fixed(f), time.Second)
		waitIdle(t, p)
		if got := ask(t, p); got != f {
			t.Fatalf("want %v, got %v", f, got)
		}
		p.Close()
	}
}

// A reader that answers anything else than the three words is unsure.
func TestAnOddAnswerIsNotKnown(t *testing.T) {
	p := New(fixed(keyfield.Field(7)), time.Second)
	defer p.Close()
	waitIdle(t, p)
	if ask(t, p) != keyfield.NotKnown || p.C.Unsure.Load() != 1 {
		t.Fatal("an answer outside the three words must read NotKnown")
	}
}

// A slow look: the caller waits the limit and no longer, gets NotKnown, and while the look is still
// running the next caller is not made to wait at all. The late answer is dropped, never given to the
// next key.
func TestTheLimitAndTheBusyPath(t *testing.T) {
	release := make(chan struct{})
	var block atomic.Bool
	start := func() (Reader, func(), error) {
		return func() keyfield.Field {
			if block.CompareAndSwap(true, false) {
				<-release
			}
			return keyfield.Secret
		}, nil, nil
	}
	p := New(start, 20*time.Millisecond)
	defer p.Close()
	waitIdle(t, p)
	ask(t, p) // the thread is idle again (block is still off)
	time.Sleep(10 * time.Millisecond)
	busy0 := p.C.Busy.Load()
	block.Store(true)
	t0 := time.Now()
	if f := p.Field(); f != keyfield.NotKnown {
		t.Fatalf("a look past the limit answered %v", f)
	}
	if d := time.Since(t0); d < 20*time.Millisecond || d > 200*time.Millisecond {
		t.Fatalf("waited %v for a 20 ms limit", d)
	}
	t1 := time.Now()
	if f := p.Field(); f != keyfield.NotKnown || p.C.Busy.Load()-busy0 != 1 {
		t.Fatalf("busy: %v, busy count %d", f, p.C.Busy.Load()-busy0)
	}
	if d := time.Since(t1); d > 5*time.Millisecond {
		t.Fatalf("a busy probe made the key wait %v", d)
	}
	close(release) // the first look ends; its Secret goes nowhere
	if f := ask(t, p); f != keyfield.Secret {
		t.Fatalf("after the slow look: %v", f)
	}
	if p.C.TimedOut.Load() != 1 {
		t.Fatalf("timed out %d", p.C.TimedOut.Load())
	}
}

func TestAStartThatFailsAnswersNotKnown(t *testing.T) {
	p := New(func() (Reader, func(), error) {
		return func() keyfield.Field { return keyfield.Secret }, nil, errors.New("no COM")
	}, time.Second)
	defer p.Close()
	waitIdle(t, p)
	if ask(t, p) != keyfield.NotKnown {
		t.Fatal("a probe whose start failed must not answer")
	}
}

func TestAPanickingLookIsNotKnownAndTheProbeLives(t *testing.T) {
	var n atomic.Int32
	p := New(func() (Reader, func(), error) {
		return func() keyfield.Field {
			if n.Add(1) == 2 {
				panic("provider")
			}
			return keyfield.Clear
		}, nil, nil
	}, time.Second)
	defer p.Close()
	waitIdle(t, p) // read 1, into nowhere
	if ask(t, p) != keyfield.NotKnown {
		t.Fatal("a panicking look must read NotKnown")
	}
	if ask(t, p) != keyfield.Clear {
		t.Fatal("the probe died with the panic")
	}
}

func TestNilProbe(t *testing.T) {
	var p *Probe
	if p.Field() != keyfield.NotKnown {
		t.Fatal()
	}
	p.Close()
}

func TestCloseRunsStop(t *testing.T) {
	stopped := make(chan struct{})
	p := New(func() (Reader, func(), error) { return fixed(keyfield.Clear)() }, time.Second)
	p.Close()
	p2 := New(func() (Reader, func(), error) {
		r, _, _ := fixed(keyfield.Clear)()
		return r, func() { close(stopped) }, nil
	}, time.Second)
	p2.Close()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not run")
	}
}

// The tracker: key rollover in a password field and its variants.
func TestTrackerRollover(t *testing.T) {
	H, Enter, A := input.Key{Scan: 0x23}, input.Key{Scan: 0x1C}, input.Key{Scan: 0x1E}
	var tr Tracker
	S, C, N := keyfield.Secret, keyfield.Clear, keyfield.NotKnown
	steps := []struct {
		k    input.Key
		down bool
		look keyfield.Field
		want keyfield.Field
	}{
		{H, true, S, S},
		{Enter, true, S, S},
		{H, false, C, S},     // the focus left the password box; H's up is still its down's
		{Enter, false, C, S}, // so is Enter's
		{A, true, C, C},      // a new press in the clear field
		{A, true, N, N},      // a repeat whose look failed: not known
		{A, true, C, N},      // stays the stricter for the press
		{A, false, C, N},
		{A, false, C, N}, // an up with no down seen: not known
		{A, true, C, C},
		{A, false, C, C},
	}
	for i, s := range steps {
		if got := tr.Key(s.k, s.down, s.look); got != s.want {
			t.Fatalf("step %d: %v", i, got)
		}
	}
	if tr.Held() != 0 {
		t.Fatalf("held %d", tr.Held())
	}
	tr.Key(H, true, S)
	if tr.Released(H) != S || tr.Released(H) != N {
		t.Fatal("held_30s release")
	}
	tr.Key(H, true, S)
	tr.ReleasedAll()
	if tr.Key(H, false, C) != N {
		t.Fatal("after release-all an up has no down")
	}
}
