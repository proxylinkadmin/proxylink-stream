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

// waitInj: an injector that waits before Ctrl, for as long as a test needs. (The Windows one waits before a text.)
type waitInj struct {
	recInj
	input.Wait
	waiting atomic.Bool
	over    atomic.Bool // the test ends the wait
	most    time.Duration
}

func (w *waitInj) Key(s uint16, e, d bool) error {
	if s == scanCtrl && d {
		w.waiting.Store(true)
		defer w.waiting.Store(false)
		began := time.Now()
		if _, err := w.Ready(func() bool { return w.over.Load() || time.Since(began) > w.most }, time.Minute); err != nil {
			return err
		}
	}
	return w.recInj.Key(s, e, d)
}

func (w *waitInj) note(s string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, s)
	return nil
}
func (w *waitInj) Button(b byte, d, _ bool, _, _ int32) error {
	return w.note(fmt.Sprintf("button %d %v", b, d))
}
func (w *waitInj) Wheel(dy, _ int16, _, _ int32) error { return w.note(fmt.Sprintf("wheel %d", dy)) }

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
	r.x.lateCh = make(chan queued, 256)
	if set != nil {
		set(r)
	}
	go r.x.inputLoop(320, 180, r.done)
	t.Cleanup(func() { r.x.cancel(nil); <-r.done })
	return r
}

func (r *waitRig) send(e input.Event) { r.x.first().takeInput(r.fwd(r.t, e), true) }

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

// inNow: a message that comes now.
func inNow(m []byte) queued { return queued{m, time.Now()} }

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

// The same in a managed PC, whose injector does not look at the console by itself. The A behind the
// Ctrl that was refused is not sent alone before the session ends.
func TestNothingBehindAWaitIsSentWhenTheConsoleMoves(t *testing.T) {
	var away atomic.Bool
	r := newWaitRig(t, func(r *waitRig) {
		r.x.a.cfg.NewInjector = func() (input.Injector, error) { return r.inj, nil }
		r.x.a.cfg.HasConsole = func() bool { return !away.Load() }
	})
	r.heldAndWaiting()
	r.send(key(scanA, true))
	r.send(key(scanA, false))
	go r.x.watchConsole()
	away.Store(true)
	r.until("what is held comes up", time.Second, func() bool { return r.inj.said() == heldUp })
	time.Sleep(60 * time.Millisecond)
	if s := r.inj.said(); s != heldUp {
		t.Errorf("sent: %s", s)
	}
	if n := r.results()[input.Applied]; n != 1 {
		t.Errorf("%d applied, want B alone", n)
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
		r.x.first().takeInput(move, true)
	}
	if n := len(r.x.inputCh); n != queueMoves {
		t.Fatalf("%d moves queued", n)
	}
	down, up := r.fwd(t, key(scanA, true)), r.fwd(t, key(scanA, false))
	for i := 0; i < 1000; i++ {
		r.x.first().takeInput(down, true)
	}
	if n := len(r.x.inputCh); n != cap(r.x.inputCh)-queueUps {
		t.Fatalf("%d queued", n)
	}
	for _, m := range [][]byte{up, r.fwd(t, input.Event{Kind: input.KindButton, Gen: 1, X: 1, Y: 1, Button: input.BtnLeft}), r.fwd(t, input.Event{Kind: input.KindRelease})} {
		n := len(r.x.inputCh)
		r.x.first().takeInput(m, true)
		if len(r.x.inputCh) != n+1 {
			t.Errorf("%q was dropped", m[9])
		}
	}
	if got, want := r.x.ic.Overflow.Load(), uint64(2000-(cap(r.x.inputCh)-queueUps)); got != want {
		t.Errorf("counted %d dropped, want %d", got, want)
	}
}

// What is typed, clicked and turned while the loop waits behind a text waits its turn, then all of it goes out
// at once. It came at a person's pace: nothing is refused, and nothing stays down. When each message came is
// what the test says, and the wait ends when the test says so: no clock of the machine is in it.
func TestWhatIsTypedDuringAWaitIsNotAFlood(t *testing.T) {
	press := func(b byte, down bool) input.Event {
		return input.Event{Kind: input.KindButton, Gen: 1, X: 1, Y: 1, Button: b, Down: down}
	}
	for name, c := range map[string]struct {
		every time.Duration
		n     int
		do    []input.Event
		calls int
	}{
		"keys, then Shift": {125 * time.Millisecond, 38, []input.Event{key(scanA, true), key(scanA, false)}, 2},
		"clicks":           {150 * time.Millisecond, 12, []input.Event{press(input.BtnLeft, true), press(input.BtnLeft, false)}, 2},
		"the wheel":        {50 * time.Millisecond, 38, []input.Event{{Kind: input.KindWheel, Gen: 1, X: 1, Y: 1, DY: 120}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newWaitRig(t, nil)
			came := time.Now()
			send := func(e input.Event) {
				ch, msg := r.seal.Seal(e)
				fwd, _, _, res := r.gate.Check(ch, msg, came)
				if fwd == nil {
					t.Fatal(res)
				}
				r.x.inputCh <- queued{fwd, came}
			}
			send(key(scanCtrl, true))
			r.until("the wait", 10*time.Second, r.inj.waiting.Load)
			send(key(scanCtrl, false))
			for i := 0; i < c.n; i++ {
				came = came.Add(c.every)
				for _, e := range c.do {
					send(e)
				}
			}
			send(key(0x2A, true))
			send(key(0x2A, false))
			r.inj.over.Store(true)
			want := 4 + c.n*c.calls
			var got map[input.Result]int
			r.until("the answers", 30*time.Second, func() bool {
				got = r.results()
				n := 0
				for _, v := range got {
					n += v
				}
				return n >= want
			})
			if got[input.Applied] != want {
				t.Errorf("answers: %v, want %d applied", got, want)
			}
			r.inj.mu.Lock()
			calls := append([]string(nil), r.inj.calls...)
			r.inj.mu.Unlock()
			if len(calls) != want || calls[0] != "key 1d true" || calls[1] != "key 1d false" || calls[want-2] != "key 2a true" || calls[want-1] != "key 2a false" {
				t.Errorf("sent %d of %d: %v", len(calls), want, calls)
			}
			if c.calls == 2 {
				for i := 2; i < len(calls)-2; i += 2 {
					if calls[i] != calls[2] || calls[i+1] != calls[3] || calls[2] == calls[3] {
						t.Fatalf("out of order at %d: %v", i, calls)
					}
				}
			}
		})
	}
}

// A real flood is capped as before, also behind a wait: 1,000 key-downs that came at once.
func TestAFloodBehindAWaitIsStillCapped(t *testing.T) {
	r := newWaitRig(t, func(r *waitRig) { r.inj.most = 100 * time.Millisecond })
	r.send(key(scanCtrl, true))
	r.until("the wait", 2*time.Second, r.inj.waiting.Load)
	at := time.Now()
	var flood [][]byte
	for i := 0; i < 1000; i++ {
		at = at.Add(time.Second) // the server's gate is not what is tested
		ch, msg := r.seal.Seal(key(scanA, true))
		fwd, _, _, res := r.gate.Check(ch, msg, at)
		if fwd == nil {
			t.Fatal(res)
		}
		flood = append(flood, fwd)
	}
	began := time.Now()
	for _, m := range flood {
		r.x.first().takeInput(m, true)
	}
	took := time.Since(began)
	r.until("the answers", 5*time.Second, func() bool { return r.results()[input.RateCapped] > 0 && len(r.x.inputCh) == 0 })
	time.Sleep(100 * time.Millisecond)
	if n, most := r.results()[input.Applied], 41+int(took.Seconds()*60); n > most {
		t.Errorf("%d went through, want %d at most", n, most)
	}
}

// The capture loop hands over another screen while a Ctrl waits behind a text. It does not stand
// still for that wait, the page hears of the screen at once, and the shortcut still arrives whole.
func TestAnotherScreenIsTakenInTheMiddleOfAWait(t *testing.T) {
	r := newWaitRig(t, func(r *waitRig) {
		r.inj.most = 1500 * time.Millisecond
		r.x.screenCh, r.x.listCh, r.x.resizeCh = make(chan screenMsg), make(chan screenMsg, 1), make(chan [4]int, 1)
		r.x.view0 = viewOf(1, 1, 1, 2)
	})
	gen := func() uint16 {
		r.x.mu.Lock()
		defer r.x.mu.Unlock()
		if r.x.st.Input == nil {
			return 0
		}
		return r.x.st.Input.Gen
	}
	r.heldAndWaiting()
	r.send(key(scanA, true))
	for i, take := range []func(){
		func() {
			if !r.x.handScreen(screenMsg{v: viewOf(2, 2, 2, 2), w: 320, h: 180, fw: 320, fh: 180, ts: 9000}) {
				t.Error("not taken")
			}
		},
		func() { r.x.tellInput(160, 90, 320, 180) },
	} {
		began := time.Now()
		take()
		r.until("the new generation", 300*time.Millisecond, func() bool { return gen() == uint16(i+2) })
		if d := time.Since(began); d > 300*time.Millisecond {
			t.Errorf("change %d: the capture loop stood still for %v", i, d)
		}
	}
	if !r.inj.waiting.Load() {
		t.Fatal("the wait was over before the change: this tests nothing")
	}
	r.until("the shortcut", 4*time.Second, func() bool { return r.inj.said() == "[key 30 true key 1d true key 1e true]" })
}
