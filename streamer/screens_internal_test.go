// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// wideInj: two screens of 320x180 side by side; it remembers where the last move landed.
type wideInj struct {
	recInj
	mu   sync.Mutex
	x, y int32
	n    int
}

var wideVirt = input.Rect{W: 640, H: 180}

func (w *wideInj) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, wideVirt, true
}
func (w *wideInj) Monitors() int { return 2 }
func (w *wideInj) Move(nx, ny int32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.x, w.y = input.Back(nx, ny, wideVirt)
	w.n++
	return nil
}
func (w *wideInj) last() (int32, int32, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.x, w.y, w.n
}

type screenLoop struct {
	t      *testing.T
	x      *sess
	inj    *wideInj
	seal   *input.Sealer
	gate   *input.Gate
	done   chan struct{}
	mu     sync.Mutex
	states []pcctl.InputState
}

func viewOf(epoch, listSeq uint32, shown uint8, n int) screens.View {
	v := screens.View{OK: true, Epoch: epoch, ListSeq: listSeq, Shown: shown, Main: shown == 1, X: int32(shown-1) * 320, W: 320, H: 180,
		Monitors: 2, VW: 640, VH: 180}
	for i := 0; i < n; i++ {
		v.List = append(v.List, screens.Output{ID: uint8(i + 1), Main: i == 0, X: int32(i) * 320, W: 320, H: 180})
	}
	return v
}

func newScreenLoop(t *testing.T) *screenLoop {
	var sid [16]byte
	rand.Read(sid[:])
	key := make([]byte, 32)
	rand.Read(key)
	r := &screenLoop{t: t, inj: &wideInj{}, seal: input.NewSealer(sid, key), done: make(chan struct{})}
	r.gate = input.NewGate(sid, input.IngestKey(key), byte(grant.Input))
	ctx, cancel := context.WithCancelCause(context.Background())
	r.x = &sess{a: &Agent{cfg: Config{NewInjector: func() (input.Injector, error) { return r.inj, nil }}},
		ctx: ctx, cancel: cancel, start: pcctl.Start{Session: sid}, key: key,
		gs:      &grantState{rights: grant.View | grant.Input, expiry: time.Now().Add(time.Hour), skew: time.Minute},
		inputCh: make(chan queued, 256), releaseCh: make(chan struct{}, 1), resizeCh: make(chan [4]int, 1),
		screenCh: make(chan screenMsg), listCh: make(chan screenMsg, 1), view0: viewOf(1, 1, 1, 2)}
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeInputState {
			var st pcctl.InputState
			if json.Unmarshal(p, &st) == nil {
				r.mu.Lock()
				r.states = append(r.states, st)
				r.mu.Unlock()
			}
		}
		return nil
	}
	go r.x.inputLoop(320, 180, r.done)
	t.Cleanup(func() {
		cancel(context.Canceled)
		<-r.done
	})
	return r
}

// last: the newest input state, once at least n were said.
func (r *screenLoop) last(n int) (pcctl.InputState, screens.List) {
	r.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		r.mu.Lock()
		have := len(r.states)
		var st pcctl.InputState
		if have > 0 {
			st = r.states[have-1]
		}
		r.mu.Unlock()
		if have >= n {
			var l screens.List
			if st.Out != "" {
				var err error
				if l, err = screens.ParseText(st.Out); err != nil {
					r.t.Fatal(err)
				}
			}
			return st, l
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%d states, want %d", have, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// move: a pointer move at (5, 7) of the picture under gen; where it landed on the desktop, and
// whether it was applied at all.
func (r *screenLoop) move(gen uint16) (int32, int32, bool) {
	r.t.Helper()
	_, _, before := r.inj.last()
	ch, msg := r.seal.Seal(input.Event{Kind: input.KindMove, Gen: gen, X: 5, Y: 7})
	fwd, _, _, res := r.gate.Check(ch, msg, time.Now())
	if fwd == nil {
		r.t.Fatal(res)
	}
	r.x.inputCh <- inNow(fwd)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if x, y, n := r.inj.last(); n > before {
			return x, y, true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return 0, 0, false
}

// The capture loop says a change of the list and a change of screen from two frames, on two
// channels. When the input loop was busy, it can take the hand-over first and the older list
// after it. That list must not put the old screen back: the state keeps saying the new screen,
// and a click of the new generation lands on the new screen.
func TestAnOlderListAfterTheHandOverIsDropped(t *testing.T) {
	for _, order := range []string{"the old list is already waiting", "the old list comes after"} {
		t.Run(order, func(t *testing.T) {
			r := newScreenLoop(t)
			old := screenMsg{v: viewOf(1, 2, 1, 2), w: 320, h: 180, ts: 500, why: screens.WhyChanged}
			hand := screenMsg{v: viewOf(2, 2, 2, 2), w: 320, h: 180, ts: 9000, why: screens.WhyAsked}
			hand.v.Served = 1
			r.last(1)
			if order == "the old list is already waiting" {
				// both are ready before the loop looks: put the list in while the loop is held busy
				// by nothing else than the hand-over's own send (the channel is unbuffered, so the
				// list is written first and the loop may pick either)
				r.x.listCh <- old
				if !r.x.handScreen(hand) {
					t.Fatal("no hand-over")
				}
			} else {
				if !r.x.handScreen(hand) {
					t.Fatal("no hand-over")
				}
				r.x.tellScreens(old)
				time.Sleep(50 * time.Millisecond) // the loop takes it (and must drop it)
			}
			time.Sleep(50 * time.Millisecond)
			st, l := r.last(2)
			if l.Shown != 2 || l.FirstTS != 9000 || st.Gen != 2 {
				t.Fatalf("the last state says screen %d from %d at generation %d; the picture is of screen 2 from 9000", l.Shown, l.FirstTS, st.Gen)
			}
			x, y, ok := r.move(st.Gen)
			if !ok || x != 320+5 || y != 7 {
				t.Fatalf("a click on the picture of screen 2 landed at %d,%d (applied %v)", x, y, ok)
			}
			// a list of the view held (the same screen, a newer list) is taken
			cur := screenMsg{v: viewOf(2, 3, 2, 3), w: 320, h: 180, ts: 9500, why: screens.WhyChanged}
			cur.v.Served, cur.v.Monitors, cur.v.VW = 1, 2, 640
			r.x.tellScreens(cur)
			deadline := time.Now().Add(2 * time.Second)
			for {
				_, l = r.last(2)
				if len(l.Outputs) == 3 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the newer list of the same screen was not taken: %+v", l)
				}
				time.Sleep(5 * time.Millisecond)
			}
			if l.Shown != 2 || l.FirstTS != 9000 || l.Why != screens.WhyChanged {
				t.Fatalf("%+v", l)
			}
		})
	}
}

func TestListIsOld(t *testing.T) {
	held := viewOf(3, 10, 2, 2)
	held.Served = 4
	same, older, other, served := held, held, held, held
	same.ListSeq = 11
	older.ListSeq = 9
	other.Epoch = 2
	served.Served = 3
	if listIsOld(held, held) || listIsOld(held, same) {
		t.Fatal("a list of the held view is old")
	}
	if !listIsOld(held, older) || !listIsOld(held, other) || !listIsOld(held, served) {
		t.Fatal("an older list is taken")
	}
}

// Before the shown screen changes for the first time the applier is told nothing: what the
// capture lists does not reach the mapping, and clicks land by the injector's own word.
func TestTheListAloneDoesNotChangeTheMapping(t *testing.T) {
	r := newScreenLoop(t)
	r.last(1)
	first := screenMsg{v: viewOf(1, 1, 1, 2), w: 320, h: 180, ts: 100, why: screens.WhyStart, first: true}
	r.x.tellScreens(first)
	wrong := screenMsg{v: viewOf(1, 2, 1, 2), w: 320, h: 180, ts: 200, why: screens.WhyChanged}
	wrong.v.Monitors, wrong.v.VW = 9, 12345 // numbers that would refuse every click if they were compared
	r.x.tellScreens(wrong)
	time.Sleep(50 * time.Millisecond)
	st, l := r.last(2)
	if l.Shown != 1 || st.Gen != 1 {
		t.Fatalf("%+v %+v", st, l)
	}
	if x, y, ok := r.move(1); !ok || x != 5 || y != 7 {
		t.Fatalf("a click on the main screen: %d,%d applied %v", x, y, ok)
	}
}

// An asked change whose picture never comes: after input.SwitchWait the session gives it up and
// asks the capture for the main screen, so the wait always ends.
func TestAnAskedScreenWithNoPictureIsGivenUp(t *testing.T) {
	var sid [16]byte
	x := &sess{a: &Agent{cfg: Config{}}, start: pcctl.Start{Session: sid}}
	app := input.NewApplier(sid, make([]byte, 32), input.RightInput, 320, 180, &wideInj{}, nil)
	t0 := time.Now()
	app.BeginSwitch(t0)
	x.wish(2, false)
	if x.giveUpSwitch(app, t0.Add(time.Second)) {
		t.Fatal("given up after a second")
	}
	if !x.giveUpSwitch(app, t0.Add(input.SwitchWait+time.Second)) {
		t.Fatal("never given up")
	}
	if app.Switching() {
		t.Fatal("still switching")
	}
	if w := x.wantOut.Load(); uint8(w) != 0 || w>>8 != 2 {
		t.Fatalf("the capture was not asked for the main screen: %x", w)
	}
	if x.ownWish.Load() != 2 {
		t.Fatal("the wish is not marked as the session's own")
	}
	if x.giveUpSwitch(app, t0.Add(time.Hour)) {
		t.Fatal("given up twice")
	}
}
