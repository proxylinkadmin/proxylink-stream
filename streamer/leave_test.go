// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// The console goes to another Windows session (svcpipe.TLeave): the worker ends its session in good order
// before the service ends the worker.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

type keyInj struct {
	mu    sync.Mutex
	calls []string
}

func (k *keyInj) say(f string, a ...any) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, fmt.Sprintf(f, a...))
	return nil
}
func (k *keyInj) all() string                      { k.mu.Lock(); defer k.mu.Unlock(); return strings.Join(k.calls, ", ") }
func (k *keyInj) Desktop() string                  { return "Default" }
func (k *keyInj) Approve(string) error             { return nil }
func (k *keyInj) Key(s uint16, _, down bool) error { return k.say("key %02x %v", s, down) }
func (k *keyInj) Text([]uint16) error              { return nil }
func (k *keyInj) Move(int32, int32) error          { return nil }
func (k *keyInj) Button(b byte, down, _ bool, _, _ int32) error {
	return k.say("button %d %v", b, down)
}
func (k *keyInj) Wheel(int16, int16, int32, int32) error { return nil }
func (k *keyInj) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, input.Rect{W: 320, H: 180}, true
}
func (k *keyInj) Layout() uint16 { return 0 }

func TestLeaveLetsGoThenSaysTheEndAndStartsNothingMore(t *testing.T) {
	inj := &keyInj{}
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.running()
	key := bytes.Repeat([]byte{9}, 32)
	seal, gate := input.NewSealer(r.sess, key), input.NewGate(r.sess, input.IngestKey(key), byte(grant.View|grant.Input))
	for _, ev := range []input.Event{
		{Kind: input.KindKey, Flags: input.FlagDown, Scan: 0x1D}, // Ctrl
		{Kind: input.KindButton, Gen: 1, X: 10, Y: 10, Button: input.BtnLeft, Down: true},
	} {
		ch, m := seal.Seal(ev)
		fwd, _, _, res := gate.Check(ch, m, time.Now())
		if fwd == nil {
			t.Fatal(res)
		}
		if err := r.srv.Write(pcctl.TypeInput, fwd); err != nil {
			t.Fatal(err)
		}
	}
	const held = "key 1d true, button 1 true"
	for end := time.Now().Add(5 * time.Second); inj.all() != held; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("held: %s", inj.all())
		}
	}

	left := make(chan time.Duration, 1)
	go func() { t0 := time.Now(); r.agent.Leave(5 * time.Second); left <- time.Since(t0) }()
	r.stopped(streamer.ErrConsoleMoved.Error())
	if got := inj.all(); got != held+", key 1d false, button 1 false" {
		t.Fatalf("when the end was said the PC had: %s", got)
	}
	r.answerStop()
	// the server may ask again before the connection closes: this worker takes no session any more
	st := pcctl.Start{Session: [16]byte{6: 0x40, 8: 0x80, 15: 1}, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}
	if err := r.srv.Write(pcctl.TypeStart, st.Marshal()); err != nil {
		t.Fatal(err)
	}
	if typ, p := r.next(pcctl.TypeRefused, pcctl.TypeNonce); typ != pcctl.TypeRefused || string(p) != "busy" {
		t.Fatalf("a start after the leave: %q %q", typ, p)
	}
	if d := <-left; d > 2*time.Second {
		t.Fatalf("leaving took %s", d)
	}
}

func TestLeaveWithNoSessionReturnsAtOnce(t *testing.T) {
	r := newPrig(t)
	t0 := time.Now()
	r.agent.Leave(5 * time.Second)
	if d := time.Since(t0); d > 100*time.Millisecond {
		t.Fatalf("%s", d)
	}
}

// A new worker connects before its checks have run: its `ready` goes out as soon as they have, not
// pcready.ChangeGap (35 s) after the first word.
func TestProductANewWorkerSaysReadyAsSoonAsItIs(t *testing.T) {
	tr := (&okChecks{}).tracker()
	r := newPrigWith(t, func(c *streamer.Config) { c.Ready = tr })
	if w, ok := pcstatus.Parse(r.alive(3 * time.Second)); !ok || w.Ready || w.QuickEnds != pcready.UnknownQuick {
		t.Fatalf("the first word: %+v", w)
	}
	t0 := time.Now()
	tr.Refresh()
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 5*time.Second)
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("ready was said after %s", d)
	}
}

// stuckSource is a screen that went away with its session: once told to be stuck, Next stays inside, as
// the capture did in our tests while it tried to open the screen again.
type stuckSource struct {
	streamer.FrameSource
	stick   chan struct{} // closed: from now on Next stays
	in      chan struct{} // one word for each Next that stays
	free    chan struct{} // closed: it may return
	endings chan struct{}
}

func (s *stuckSource) Next(d time.Duration) (*media.Frame, error) {
	select {
	case <-s.stick:
		select {
		case s.in <- struct{}{}:
		default:
		}
		<-s.free
	default:
	}
	return s.FrameSource.Next(d)
}
func (s *stuckSource) Ending() { close(s.endings) }

func newStuckSource() *stuckSource {
	return &stuckSource{FrameSource: synth.NewSource(320, 180, 30, "idle"), stick: make(chan struct{}), in: make(chan struct{}, 1),
		free: make(chan struct{}), endings: make(chan struct{})}
}

func waitClosed(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

// Measured on Windows 11, 4 of 4: the Stop waited for the capture, and the worker's 2 s were over first.
func TestLeaveSaysTheEndBeforeItWaitsForTheCapture(t *testing.T) {
	src := newStuckSource()
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) { return src, nil }
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	close(src.stick)
	<-src.in
	left := make(chan struct{})
	go func() { r.agent.Leave(5 * time.Second); close(left) }()
	r.stopped(streamer.ErrConsoleMoved.Error()) // src.free is still open: the capture has not come back
	waitClosed(t, "the source did not hear that the session is ending", src.endings)
	r.answerStop()
	stays := func(why string) {
		t.Helper()
		select {
		case <-left:
			t.Fatal(why)
		case <-time.After(300 * time.Millisecond):
		}
	}
	stays("the worker left before its session was over")
	close(src.free)
	waitClosed(t, "the worker did not leave", left)
}

// Measured on Windows 11, 4 of 4: the Stop was written, the process ended, and the Stop never arrived. The worker
// stays until the server has answered it, and no longer.
func TestLeaveWaitsForTheServersAnswer(t *testing.T) {
	for _, gone := range []bool{false, true} {
		r := newPrig(t)
		r.start()
		r.grant(r.withSeal(r.fields("screen"), r.box))
		r.running()
		left := make(chan struct{})
		go func() { r.agent.Leave(8 * time.Second); close(left) }()
		r.stopped(streamer.ErrConsoleMoved.Error())
		select {
		case <-left:
			t.Fatal("the worker left and does not know whether the server heard it")
		case <-time.After(500 * time.Millisecond):
		}
		if gone {
			r.srv.Close()
		} else {
			r.answerStop()
		}
		waitClosed(t, "the worker did not leave", left)
	}
}

// answerStop: what ingest says at every end of a session.
func (r *prig) answerStop() {
	r.t.Helper()
	if err := r.srv.Write(pcctl.TypeStop, []byte("ended")); err != nil {
		r.t.Fatal(err)
	}
}

// ... and what never comes back does not hold it longer than its limit.
func TestLeaveKeepsItsLimit(t *testing.T) {
	src := newStuckSource()
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) { return src, nil }
	})
	defer close(src.free)
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	close(src.stick)
	<-src.in
	t0 := time.Now()
	r.agent.Leave(600 * time.Millisecond)
	if d := time.Since(t0); d < 550*time.Millisecond || d > 2*time.Second {
		t.Fatalf("it took %s", d)
	}
	r.stopped(streamer.ErrConsoleMoved.Error())
}

// Once the server has answered, a capture that is stuck gets half of the limit: the rest is the process's
// own end, before the service ends it (measured on Windows 11: 1 of 4 had to be ended).
func TestLeaveGivesAStuckCaptureHalfOfItsLimit(t *testing.T) {
	src := newStuckSource()
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) { return src, nil }
	})
	defer close(src.free)
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	close(src.stick)
	<-src.in
	took := make(chan time.Duration, 1)
	t0 := time.Now()
	go func() { r.agent.Leave(4 * time.Second); took <- time.Since(t0) }()
	r.stopped(streamer.ErrConsoleMoved.Error())
	r.answerStop()
	if d := <-took; d < 1900*time.Millisecond || d > 3500*time.Millisecond {
		t.Fatalf("it took %s, want half of the limit", d)
	}
}

// A console that moves while the screen is still being opened: nothing is held yet, so nothing is waited for.
func TestLeaveWhileTheScreenIsOpened(t *testing.T) {
	opening, open := make(chan struct{}), make(chan struct{})
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) {
			close(opening)
			<-open
			return synth.NewSource(320, 180, 30, "idle"), nil
		}
	})
	defer close(open)
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	waitClosed(t, "the screen was not opened", opening)
	go r.agent.Leave(5 * time.Second)
	r.stopped(streamer.ErrConsoleMoved.Error())
}

// slowService: a service whose answer to "session ended" does not come.
type slowService struct {
	streamer.PCService
	asked, answer chan struct{}
}

func (s *slowService) SessionStart([grant.NonceLen]byte, [grant.BoxLen]byte, string, []byte) string {
	return "shown"
}
func (s *slowService) SASPolicy() string { return "services" }
func (s *slowService) SessionEnd(bool)   { close(s.asked); <-s.answer }

// The order of the end, whole: the keys, the Stop, and only then the service and the capture.
func TestLeaveSaysTheEndBeforeItAsksTheService(t *testing.T) {
	inj, svc := &keyInj{}, &slowService{asked: make(chan struct{}), answer: make(chan struct{})}
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
		c.Service = svc
	})
	defer close(svc.answer)
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	go r.agent.Leave(5 * time.Second)
	r.stopped(streamer.ErrConsoleMoved.Error()) // svc.answer is still open
	waitClosed(t, "the service was not told", svc.asked)
}

// deadDesk: Windows' calls about the desktop do not come back any more, as in a session it is closing.
type deadDesk struct {
	*keyInj
	stick chan struct{} // closed: from now on they stay
	in    chan struct{}
	free  chan struct{}
}

func (d *deadDesk) Desktop() string {
	select {
	case <-d.stick:
		select {
		case d.in <- struct{}{}:
		default:
		}
		<-d.free
	default:
	}
	return "Default"
}

func TestLeaveDoesNotWaitForAnInputLoopThatHoldsNothing(t *testing.T) {
	inj := &deadDesk{keyInj: &keyInj{}, stick: make(chan struct{}), in: make(chan struct{}, 1), free: make(chan struct{})}
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
	})
	defer close(inj.free)
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.running()
	close(inj.stick)
	<-inj.in // the loop's own look, once a second
	go r.agent.Leave(5 * time.Second)
	r.stopped(streamer.ErrConsoleMoved.Error())
}

// stuckKey: the call that lets a key go does not come back any more.
type stuckKey struct {
	*keyInj
	down, up, free chan struct{}
}

func (k *stuckKey) Key(s uint16, ext, down bool) error {
	if down {
		close(k.down)
		return k.keyInj.Key(s, ext, down)
	}
	close(k.up)
	<-k.free
	return nil
}

// A held key whose release hangs does not keep the end from the server. It is waited for first.
func TestLeaveSaysTheEndWhenAKeyReleaseHangs(t *testing.T) {
	inj := &stuckKey{keyInj: &keyInj{}, down: make(chan struct{}), up: make(chan struct{}), free: make(chan struct{})}
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
	})
	defer close(inj.free)
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.running()
	key := bytes.Repeat([]byte{9}, 32)
	ch, m := input.NewSealer(r.sess, key).Seal(input.Event{Kind: input.KindKey, Flags: input.FlagDown, Scan: 0x1D}) // Ctrl
	fwd, _, _, res := input.NewGate(r.sess, input.IngestKey(key), byte(grant.View|grant.Input)).Check(ch, m, time.Now())
	if fwd == nil {
		t.Fatal(res)
	}
	if err := r.srv.Write(pcctl.TypeInput, fwd); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "the key did not go down", inj.down)
	from := time.Now()
	left := make(chan struct{})
	go func() { r.agent.Leave(2 * time.Second); close(left) }() // the managed service's own limit
	waitClosed(t, "the key was not let go", inj.up)
	r.stopped(streamer.ErrConsoleMoved.Error())
	if took := time.Since(from); took < 500*time.Millisecond || took > 1800*time.Millisecond {
		t.Errorf("the end was said after %v, want about 1 s", took)
	}
	waitClosed(t, "Leave did not return", left)
}

// The worker sees by itself that the console went, says the end, and stays: only the service sends it away.
func TestASessionEndsWhenItsConsoleGoes(t *testing.T) {
	var away atomic.Bool
	r := newPrigWith(t, func(c *streamer.Config) { c.HasConsole = func() bool { return !away.Load() } })
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	away.Store(true)
	r.stopped(streamer.ErrConsoleMoved.Error())
	r.answerStop()
	away.Store(false) // it came back before the service looked: the next window opens
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.running()
	t0 := time.Now()
	away.Store(true)
	r.stopped(streamer.ErrConsoleMoved.Error())
	r.answerStop()
	r.agent.Leave(5 * time.Second) // the service's word after it: the end was said and answered already
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("it took %s", d)
	}
}

// The console went and came back, and the next session of this worker is ending for another reason when the
// service's word comes: that session's own Stop and answer are waited for, not the old one's.
func TestLeaveWaitsForTheLastSessionNotForAnOlderOne(t *testing.T) {
	var away atomic.Bool
	src := make(chan *stuckSource, 4)
	r := newPrigWith(t, func(c *streamer.Config) {
		c.HasConsole = func() bool { return !away.Load() }
		c.NewSource = func() (streamer.FrameSource, error) { s := newStuckSource(); src <- s; return s, nil }
	})
	session := func() {
		t.Helper()
		r.start()
		r.grant(r.withSeal(r.fields("screen"), r.box))
		r.running()
	}
	session()
	<-src
	away.Store(true)
	r.stopped(streamer.ErrConsoleMoved.Error()) // the server answers it late, with the next session's start
	away.Store(false)
	r.answerStop()
	session()
	(<-src).FrameSource.Close()

	// the second one was stopped by the server: there is no answer to wait for
	r.answerStop()
	for end := time.Now().Add(5 * time.Second); r.agent.InSession(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the session did not end")
		}
	}
	t0 := time.Now()
	r.agent.Leave(3 * time.Second)
	if d := time.Since(t0); d > time.Second {
		t.Errorf("Leave took %s", d)
	}
}

// A session that ended by itself a moment ago: its Stop is on the way, and a process that ends now would take
// it along. One that ended long ago is not waited for, answer or not.
func TestLeaveRightAfterAnEndOfAnotherKind(t *testing.T) {
	for _, long := range []bool{false, true} {
		src := make(chan *failingSource, 1)
		r := newPrigWith(t, func(c *streamer.Config) {
			c.NewSource = func() (streamer.FrameSource, error) {
				s := &failingSource{FrameSource: synth.NewSource(320, 180, 30, "idle")}
				src <- s
				return s, nil
			}
		})
		r.start()
		r.grant(r.withSeal(r.fields("screen"), r.box))
		r.running()
		(<-src).fail.Store(true)
		r.next(pcctl.TypeStop) // no answer yet
		for r.agent.InSession() {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		limit := time.Second
		if long {
			time.Sleep(limit)
		}
		t0 := time.Now()
		r.agent.Leave(limit)
		if d := time.Since(t0); long != (d < 100*time.Millisecond) {
			t.Errorf("long ended %v: Leave took %s", long, d)
		}
	}
}

type failingSource struct {
	streamer.FrameSource
	fail atomic.Bool
}

func (s *failingSource) Next(d time.Duration) (*media.Frame, error) {
	if s.fail.Load() {
		return nil, errors.New("the screen is gone")
	}
	return s.FrameSource.Next(d)
}

// Our server knows a picture that ended because the screen was given up by these very words.
func TestTheWordsOfAScreenGivenUpAreOneInBothPlaces(t *testing.T) {
	if streamer.ErrConsoleMoved.Error() != pcctl.ScreenGivenUp {
		t.Fatalf("%q and %q", streamer.ErrConsoleMoved, pcctl.ScreenGivenUp)
	}
}
