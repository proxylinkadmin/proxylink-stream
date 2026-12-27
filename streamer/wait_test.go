// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

const scanCtrl, scanA = 0x1D, 0x1E

// waitInj: an injector that waits before Ctrl, as the Windows one does behind a text into Notepad.
type waitInj struct {
	recInj
	input.Wait
	waiting atomic.Bool
	most    time.Duration
	n       atomic.Int64
}

func (w *waitInj) Key(s uint16, e, d bool) error {
	if s == scanCtrl && d {
		w.waiting.Store(true)
		defer w.waiting.Store(false)
		began := time.Now()
		if err := w.Taken(func() (int, bool) {
			if time.Since(began) > w.most {
				return -1, false
			}
			return int(w.n.Add(1)), false
		}, -1); err != nil {
			return err
		}
	}
	return w.recInj.Key(s, e, d)
}

// said: what was sent, without the key-up of an A that never went down: it does nothing.
func (w *waitInj) said() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	a := false
	for _, c := range w.calls {
		if a = a || c == "key 1e true"; a || c != "key 1e false" {
			out = append(out, c)
		}
	}
	return fmt.Sprint(out)
}

type waitRig struct {
	*loopRig
	inj *waitInj
	t   *testing.T
}

func newWaitRig(t *testing.T, set func(*waitRig)) *waitRig {
	r := &waitRig{loopRig: newLoopRig(t), inj: &waitInj{most: time.Minute}, t: t}
	here := func() bool { return true }
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return pinnedInjector{inj: r.inj, here: here}, nil }
	r.x.lateCh = make(chan []byte, 256)
	if set != nil {
		set(r)
	}
	go r.x.inputLoop(320, 180, r.done)
	t.Cleanup(func() { r.x.cancel(nil); <-r.done })
	return r
}

func (r *waitRig) send(e input.Event) { r.x.takeInput(r.fwd(r.t, e), true) }

func (r *waitRig) until(what string, most time.Duration, f func() bool) time.Duration {
	r.t.Helper()
	began := time.Now()
	for !f() {
		if time.Since(began) > most {
			r.t.Fatalf("%s: not within %v (%s)", what, most, r.inj.said())
		}
		time.Sleep(time.Millisecond)
	}
	return time.Since(began)
}

// heldAndWaiting: B is down, and the Ctrl behind it waits.
func (r *waitRig) heldAndWaiting() {
	r.t.Helper()
	r.send(key(0x30, true))
	r.send(key(scanCtrl, true))
	r.until("the wait", 2*time.Second, r.inj.waiting.Load)
}

const heldUp = "[key 30 true key 30 false]" // B was let go, and Ctrl never went down

// Whatever has to let go ends the wait: what is held comes up within the 200 ms the service gives, the
// Ctrl that waited is not sent, and neither is anything behind it.
func TestLettingGoDoesNotWaitBehindAText(t *testing.T) {
	for name, end := range map[string]func(r *waitRig){
		"stop from the server": func(r *waitRig) { r.x.cancel(fmt.Errorf("stopped by the server")) },
		"release from the server": func(r *waitRig) {
			r.x.releaseCh <- struct{}{}
		},
		"the service asks to let go": func(r *waitRig) {
			select {
			case <-r.x.a.holds.letGo():
			case <-time.After(time.Second):
				r.t.Error("the service had no answer")
			}
		},
		"silence":      func(r *waitRig) { r.x.line.mu.Lock(); r.x.line.off = true; r.x.line.mu.Unlock() },
		"grant's end":  func(r *waitRig) { r.x.gs.mu.Lock(); r.x.gs.expiry = time.Now().Add(-time.Hour); r.x.gs.mu.Unlock() },
		"page release": func(r *waitRig) { r.send(input.Event{Kind: input.KindRelease}) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWaitRig(t, func(r *waitRig) { r.x.a.holds.init() })
			r.heldAndWaiting()
			r.send(key(scanA, true))
			r.send(key(scanA, false))
			began := time.Now()
			end(r)
			r.until("what is held comes up", 200*time.Millisecond-time.Since(began), func() bool { return r.inj.said() == heldUp })
			time.Sleep(60 * time.Millisecond)
			if s := r.inj.said(); s != heldUp {
				t.Errorf("sent: %s", s)
			}
		})
	}
}

// The console went to another Windows session during the wait: nothing more is sent.
func TestAWaitEndsWhenTheConsoleMoves(t *testing.T) {
	var away atomic.Bool
	r := newWaitRig(t, func(r *waitRig) { r.x.a.cfg.HasConsole = func() bool { return !away.Load() } })
	r.heldAndWaiting()
	away.Store(true)
	r.until("the end of the wait", 200*time.Millisecond, func() bool { return !r.inj.waiting.Load() })
	time.Sleep(60 * time.Millisecond)
	if s := r.inj.said(); s != "[key 30 true]" {
		t.Errorf("sent: %s", s)
	}
}

// After the page's release the session goes on: only the shortcut that stood before it is refused.
func TestTypingGoesOnAfterAReleaseThatEndedAWait(t *testing.T) {
	r := newWaitRig(t, nil)
	r.heldAndWaiting()
	r.send(key(scanA, true))
	r.send(input.Event{Kind: input.KindRelease})
	r.send(key(0x2E, true))
	r.send(key(0x2E, false))
	want := "[key 30 true key 30 false key 2e true key 2e false]"
	r.until("the key behind the release", time.Second, func() bool { return r.inj.said() == want })
	got := map[input.Result]int{}
	r.until("the answers", time.Second, func() bool { got = r.results(); return got[input.Applied] == 4 })
	if got[input.Stopped] != 2 {
		t.Errorf("answers: %v", got)
	}
}

// Nobody ends the wait: Ctrl and the key behind it go out in their order.
func TestAShortcutBehindATextArrives(t *testing.T) {
	r := newWaitRig(t, func(r *waitRig) { r.inj.most = 100 * time.Millisecond })
	r.send(key(scanCtrl, true))
	r.send(key(scanA, true))
	r.until("the shortcut", 2*time.Second, func() bool { return r.inj.said() == "[key 1d true key 1e true]" })
}

// The loop stands still and the mouse goes on moving: the moves do not take the places of what lets go.
func TestAFullQueueOfMovesStillTakesAKeyUp(t *testing.T) {
	r := newLoopRig(t)
	move := r.fwd(t, input.Event{Kind: input.KindMove, Gen: 1, X: 1, Y: 1})
	for i := 0; i < 1000; i++ {
		r.x.takeInput(move, true)
	}
	if n := len(r.x.inputCh); n != queueMoves {
		t.Fatalf("%d moves queued", n)
	}
	down, up := r.fwd(t, key(scanA, true)), r.fwd(t, key(scanA, false))
	for i := 0; i < 1000; i++ {
		r.x.takeInput(down, true)
	}
	if n := len(r.x.inputCh); n != cap(r.x.inputCh)-queueUps {
		t.Fatalf("%d queued", n)
	}
	for _, m := range [][]byte{up, r.fwd(t, input.Event{Kind: input.KindButton, Gen: 1, X: 1, Y: 1, Button: input.BtnLeft}), r.fwd(t, input.Event{Kind: input.KindRelease})} {
		n := len(r.x.inputCh)
		r.x.takeInput(m, true)
		if len(r.x.inputCh) != n+1 {
			t.Errorf("%q was dropped", m[9])
		}
	}
	if got, want := r.x.ic.Overflow.Load(), uint64(2000-(cap(r.x.inputCh)-queueUps)); got != want {
		t.Errorf("counted %d dropped, want %d", got, want)
	}
}
