// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

// What the technician holds down when the service ends the worker by force. Windows does not let go of a
// key or a button whose sender is gone, so the worker must do it first, and End session must not wait for
// a worker that cannot.

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// heldKeys is the PC's keyboard and mouse: what is down stays down until somebody lets go of it. Once the
// worker was ended by force nothing of it arrives any more.
type heldKeys struct {
	killed atomic.Bool
	hang   chan struct{} // non-nil: letting go never returns until it is closed

	mu   sync.Mutex
	down map[string]bool
	n    int // calls that pressed something
}

func (k *heldKeys) set(name string, down bool) error {
	if !down && k.hang != nil {
		<-k.hang
	}
	if k.killed.Load() {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if down {
		k.down[name] = true
		k.n++
	} else {
		delete(k.down, name)
	}
	return nil
}

func (k *heldKeys) held() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return fmt.Sprint(k.down)
}
func (k *heldKeys) presses() int { k.mu.Lock(); defer k.mu.Unlock(); return k.n }

func (*heldKeys) Desktop() string      { return "Default" }
func (*heldKeys) Approve(string) error { return nil }
func (k *heldKeys) Key(scan uint16, _, down bool) error {
	return k.set(fmt.Sprintf("key %02x", scan), down)
}
func (*heldKeys) Text([]uint16) error                    { return nil }
func (*heldKeys) Move(int32, int32) error                { return nil }
func (*heldKeys) Wheel(int16, int16, int32, int32) error { return nil }
func (*heldKeys) Layout() uint16                         { return 0x409 }
func (*heldKeys) Geometry() (out, virt input.Rect, _ bool) {
	r := input.Rect{W: 320, H: 180}
	return r, r, true
}
func (k *heldKeys) Button(b byte, down, _ bool, _, _ int32) error {
	return k.set(fmt.Sprintf("button %d", b), down)
}

const bothDown = "map[button 1:true key 2a:true]"

type sender struct {
	r    *together
	seal *input.Sealer
	gate *input.Gate
	gen  uint16
}

func (s *sender) send(e input.Event) {
	s.r.t.Helper()
	e.Gen = s.gen
	ch, sealed := s.seal.Seal(e)
	fwd, _, _, res := s.gate.Check(ch, sealed, time.Now())
	if fwd == nil {
		s.r.t.Fatalf("our own gate: %s", res)
	}
	if err := s.r.srv.Write(pcctl.TypeInput, fwd); err != nil {
		s.r.t.Fatal(err)
	}
}

// holding: a window, in which the technician holds Shift and the left mouse button.
func (r *together) holding(k *heldKeys) *sender {
	r.t.Helper()
	r.window()
	var st pcctl.InputState
	if err := json.Unmarshal(r.next(pcctl.TypeInputState), &st); err != nil || st.Hold != "" || st.Secure {
		r.t.Fatalf("input is not open: %+v %v", st, err)
	}
	s := &sender{r: r, seal: input.NewSealer(r.sess, r.key), gate: input.NewGate(r.sess, input.IngestKey(r.key), input.RightInput), gen: st.Gen}
	s.send(input.Event{Kind: input.KindKey, Scan: 0x2A, Flags: input.FlagDown})
	s.send(input.Event{Kind: input.KindButton, X: 9, Y: 9, Button: input.BtnLeft, Down: true})
	for i := 0; k.held() != bothDown; i++ {
		if i > 500 {
			r.t.Fatalf("held: %s", k.held())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s
}

func (r *together) end(want uint32) time.Duration {
	r.t.Helper()
	t0 := time.Now()
	select {
	case c := <-r.code:
		if c != want {
			r.t.Fatalf("ended with %d (%s), want %d\n%s", c, Why(c), want, r.h.log())
		}
	case <-time.After(10 * time.Second):
		r.t.Fatalf("did not end\n%s", r.h.log())
	}
	return time.Since(t0)
}

func newHeldKeys() *heldKeys { return &heldKeys{down: map[string]bool{}} }

// Every end of the service while a technician holds something.
func TestNothingStaysDownWhenTheServiceEnds(t *testing.T) {
	for _, c := range []struct {
		name string
		want uint32
		do   func(r *together)
	}{
		{"End session", ExitPersonEnd, func(r *together) { r.h.person() }},
		{"the service is stopped", ExitStopped, func(r *together) { close(r.stop) }},
		{"the tool is gone", ExitToolGone, func(r *together) { close(r.h.parentDone) }},
		{"a grant was refused", ExitRefused, func(r *together) { r.ask(pcctl.TypeRenew, nil, "start") }},
		{"the time is up", ExitExpired, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			k := newHeldKeys()
			r := newTogether(t, k, func(h *fakeHost) {
				if c.do == nil {
					h.config = strings.Replace(h.config, "3540000", "4000", 1)
				}
			})
			r.holding(k)
			if c.do != nil {
				c.do(r)
			}
			r.end(c.want)
			if !k.killed.Load() {
				t.Fatal("the worker was left running")
			}
			if got := k.held(); got != "map[]" {
				t.Fatalf("still down on the person's PC: %s\n%s", got, r.h.log())
			}
			if strings.Contains(r.h.log(), "did not say") {
				t.Fatal(r.h.log())
			}
		})
	}
}

// The notice is gone for good: the technician's window ends, the session goes on, and nothing stays down.
func TestNothingStaysDownWhenTheNoticeIsLost(t *testing.T) {
	k := newHeldKeys()
	r := newTogether(t, k, nil)
	r.holding(k)
	r.h.mu.Lock()
	lost := r.h.lost
	r.h.mu.Unlock()
	lost()
	for i := 0; !k.killed.Load(); i++ {
		if i > 500 {
			t.Fatal("the window goes on")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := k.held(); got != "map[]" {
		t.Fatalf("still down: %s", got)
	}
	close(r.stop)
	r.end(ExitStopped)
}

// A worker that hangs while it lets go: End session ends all the same, at most letGoWait later.
func TestEndDoesNotWaitForAWorkerThatHangs(t *testing.T) {
	k := newHeldKeys()
	k.hang = make(chan struct{})
	r := newTogether(t, k, nil)
	r.holding(k)
	r.h.person()
	took := r.end(ExitPersonEnd)
	close(k.hang)
	if took < letGoWait-20*time.Millisecond || took > letGoWait+500*time.Millisecond { // the rest is this machine's
		t.Fatalf("it took %s", took)
	}
	if !k.killed.Load() || !strings.Contains(r.h.log(), "did not say within 200ms") {
		t.Fatalf("killed %v\n%s", k.killed.Load(), r.h.log())
	}
}

// Another Windows session has the console: nothing at all is sent to Windows, a key-up neither, and the
// picture is not kept for the wait.
func TestAMovedConsoleIsNotAskedToLetGo(t *testing.T) {
	k := newHeldKeys()
	r := newTogether(t, k, nil)
	r.holding(k)
	r.h.mu.Lock()
	r.h.console = 2
	r.h.mu.Unlock()
	for i := 0; !k.killed.Load(); i++ {
		if i > 100 {
			t.Fatal("the picture was not stopped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := k.held(); got != bothDown {
		t.Fatalf("something was sent to Windows: %s", got)
	}
	if strings.Contains(r.h.log(), "did not say") {
		t.Fatal(r.h.log())
	}
	close(r.stop)
	r.end(ExitStopped)
}

// ... but our server hears from the PC itself that the window is over, before the worker is ended, and
// within the 500 ms of the contract.
func TestAMovedConsoleIsSaidToTheServer(t *testing.T) {
	r := newTogether(t, newHeldKeys(), nil)
	r.window()
	t0 := time.Now()
	r.h.mu.Lock()
	r.h.console = 2
	r.h.mu.Unlock()
	if why := string(r.next(pcctl.TypeStop)); !strings.HasSuffix(why, streamer.ErrConsoleMoved.Error()) {
		t.Fatalf("the PC's Stop says %q", why)
	}
	for !r.h.screen.killed.Load() {
		if time.Since(t0) > 2*time.Second {
			t.Fatal("the worker was not ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d := time.Since(t0); d > tickEvery+leaveWait+200*time.Millisecond { // the rest is this machine's
		t.Fatalf("it took %s", d)
	}
	close(r.stop)
	r.end(ExitStopped)
}

// Once asked, the worker presses nothing any more, whatever is still on its way.
func TestNothingIsPressedAfterLettingGo(t *testing.T) {
	k := newHeldKeys()
	r := newTogether(t, k, nil)
	s := r.holding(k)
	if !r.h.server.Load().LetGo(5 * time.Second) {
		t.Fatal("it did not say that it let go")
	}
	if got := k.held(); got != "map[]" {
		t.Fatalf("still down: %s", got)
	}
	n := k.presses()
	s.send(input.Event{Kind: input.KindKey, Scan: 0x1D, Flags: input.FlagDown})
	time.Sleep(200 * time.Millisecond)
	if k.presses() != n {
		t.Fatal("a key went down after it")
	}
	close(r.stop)
	r.end(ExitStopped)
}

// The call that lets a key go hangs, and then the console goes to another session: our server still hears the
// PC's own Stop, inside the 400 ms the worker gets. (A release that begins after the console went is not sent to
// Windows at all: streamer's pinnedInjector.)
func TestAHungKeyReleaseDoesNotTakeTheStop(t *testing.T) {
	k := newHeldKeys()
	k.hang = make(chan struct{})
	defer close(k.hang)
	r := newTogether(t, k, nil)
	s := r.holding(k)
	s.send(input.Event{Kind: input.KindKey, Scan: 0x2A})
	time.Sleep(100 * time.Millisecond) // the worker is in it
	t0 := time.Now()
	r.h.mu.Lock()
	r.h.console = 2
	r.h.mu.Unlock()
	if why := string(r.next(pcctl.TypeStop)); !strings.HasSuffix(why, streamer.ErrConsoleMoved.Error()) {
		t.Errorf("the Stop says %q", why)
	}
	if d := time.Since(t0); d < 150*time.Millisecond || d > leaveWait+tickEvery {
		t.Errorf("the Stop came after %v", d)
	}
}

// The person signs out: Windows ends the worker of that sign-in without a word, so the PC's Stop goes while the tool still waits.
func TestASignOutIsSaidToTheServerBeforeWindowsEndsTheWorker(t *testing.T) {
	k := newHeldKeys()
	r := newTogether(t, k, func(h *fakeHost) { h.signedIn = atThePC().signedIn })
	r.holding(k)
	t0 := time.Now()
	r.h.mu.Lock()
	r.h.signedOut = true
	r.h.mu.Unlock()
	if why := string(r.next(pcctl.TypeStop)); why != pcctl.ScreenGivenUp {
		t.Fatalf("the PC's Stop says %q", why)
	}
	if d := time.Since(t0); d > 900*time.Millisecond { // the tool gives a second
		t.Fatalf("after %s", d)
	}
	if got := k.held(); got != "map[]" {
		t.Fatalf("still held: %s", got)
	}
	close(r.stop)
	r.end(ExitStopped)
}
