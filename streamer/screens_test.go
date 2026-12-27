// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"bytes"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/screens"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// twoScreens: a source of a PC with two screens of the SAME size (the hard
// case: nothing in the picture's size says which one it is of). It behaves as
// the capture does: a wish is answered with the first picture of the wished
// screen, and the view's epoch moves in the call that hands that picture out.
type twoScreens struct {
	mu     sync.Mutex
	src    map[uint8]*synth.Source
	view   screens.View
	wish   uint8
	seq    uint32
	gone   bool // screen 2 was unplugged
	flap   int  // unasked changes still to make, one per picture
	wishes int
}

func newTwoScreens() *twoScreens {
	s := &twoScreens{src: map[uint8]*synth.Source{1: synth.NewSource(320, 180, 30, "video"), 2: synth.NewSource(320, 180, 30, "video")}}
	s.view = screens.View{OK: true, Epoch: 1, ListSeq: 1, Shown: 1, Main: true, W: 320, H: 180, Monitors: 2, VW: 640, VH: 180, List: s.list()}
	return s
}

func (s *twoScreens) list() []screens.Output {
	l := []screens.Output{{ID: 1, Main: true, W: 320, H: 180}}
	if !s.gone {
		l = append(l, screens.Output{ID: 2, X: 320, W: 320, H: 180})
	}
	return l
}

func (s *twoScreens) show(id uint8) {
	s.view.Shown, s.view.Main, s.view.X = id, id == 1, int32(id-1)*320
	s.view.Epoch++
}

func (s *twoScreens) Name() string     { return "two-screens" }
func (s *twoScreens) Size() (int, int) { return 320, 180 }
func (s *twoScreens) Close() error     { return nil }
func (s *twoScreens) Screen() screens.View {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view
}
func (s *twoScreens) Want(id uint8, seq uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq != s.seq {
		s.wish, s.seq = id, seq
		s.wishes++
	}
}
func (s *twoScreens) unplug() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone = true
}
func (s *twoScreens) Next(d time.Duration) (*media.Frame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.src[s.view.Shown].Next(d)
	if f == nil || err != nil {
		return f, err
	}
	if s.gone && len(s.view.List) == 2 {
		s.view.List, s.view.Monitors, s.view.VW = s.list(), 1, 320
		s.view.ListSeq++
		if s.view.Shown == 2 {
			s.show(1)
			s.view.Lost = true
			f, err = s.src[1].Next(d)
		}
	}
	if s.seq != s.view.Served {
		want := s.wish
		if want == 0 {
			want = 1
		}
		s.view.Served, s.view.Lost = s.seq, false
		if want != s.view.Shown {
			s.show(want)
			f, err = s.src[want].Next(d)
		}
	}
	if s.flap > 0 {
		s.flap--
		s.view.Epoch++ // the shown screen's place moved, unasked
	}
	return f, err
}

// monitorsAsked: how often any session's injector was asked for the monitor count.
var monitorsAsked atomic.Int64

// nilInj: an injector that takes everything (the session has input).
type nilInj struct{}

func (nilInj) Desktop() string                             { return "Default" }
func (nilInj) Approve(string) error                        { return nil }
func (nilInj) Key(uint16, bool, bool) error                { return nil }
func (nilInj) Text([]uint16) error                         { return nil }
func (nilInj) Move(int32, int32) error                     { return nil }
func (nilInj) Button(byte, bool, bool, int32, int32) error { return nil }
func (nilInj) Wheel(int16, int16, int32, int32) error      { return nil }
func (nilInj) Layout() uint16                              { return 0 }
func (nilInj) Monitors() int                               { monitorsAsked.Add(1); return 2 }
func (nilInj) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, input.Rect{W: 640, H: 180}, true
}

type screenRig struct {
	*prig
	src  *twoScreens
	encs *encoders
	seal *input.Sealer
	gate *input.Gate
}

func newScreenRig(t *testing.T, src *twoScreens, newEnc func(byte, media.EncoderConfig) (media.Encoder, error)) *screenRig {
	r := &screenRig{src: src, encs: &encoders{}}
	if newEnc == nil {
		newEnc = r.encs.make
	}
	r.prig = newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
		cfg.NewEncoder = newEnc
		cfg.NewInjector = func() (input.Injector, error) { return nilInj{}, nil }
		cfg.NoticeOptional = true
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	key := bytes.Repeat([]byte{9}, 32)
	r.seal = input.NewSealer(r.sess, key)
	r.gate = input.NewGate(r.sess, input.IngestKey(key), input.RightInput)
	return r
}

func (r *screenRig) hello() pcctl.Hello {
	_, p := r.next(pcctl.TypeHello)
	var h pcctl.Hello
	if err := json.Unmarshal(p, &h); err != nil {
		r.t.Fatal(err)
	}
	_ = r.srv.Write(pcctl.TypeGo, nil)
	return h
}

// ask: the technician's request for a screen, as ingest forwards it.
func (r *screenRig) ask(id uint8) {
	ch, msg := r.seal.Seal(input.Event{Kind: input.KindOutput, Output: id})
	fwd, _, _, res := r.gate.Check(ch, msg, time.Now())
	if fwd == nil {
		r.t.Fatalf("the gate refused the request: %s", res)
	}
	if err := r.srv.Write(pcctl.TypeInput, fwd); err != nil {
		r.t.Fatal(err)
	}
}

// alive: the server's keep-alive (a session with a silent server ends after five seconds).
func (r *screenRig) alive() { _ = r.srv.Write(pcctl.TypeAlive, nil) }

type said struct {
	st   pcctl.InputState
	list screens.List
	ok   bool // the state carried a list
}

// state: the next input state for which want holds (Stop fails the test).
func (r *screenRig) state(what string, want func(said) bool) said {
	r.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r.alive()
		typ, p := r.next(pcctl.TypeInputState, pcctl.TypeStop)
		if typ == pcctl.TypeStop {
			r.t.Fatalf("waiting for %s: the session stopped: %s", what, p)
		}
		if len(p) > 512 {
			r.t.Fatalf("an input state of %d bytes", len(p))
		}
		var s said
		if err := json.Unmarshal(p, &s.st); err != nil {
			r.t.Fatal(err)
		}
		if s.st.Out != "" {
			l, err := screens.ParseText(s.st.Out)
			if err != nil {
				r.t.Fatalf("the list %q: %v", s.st.Out, err)
			}
			if !l.Fits(s.st.W, s.st.H) {
				r.t.Fatalf("the shown screen is smaller than the picture: %+v, %dx%d", l, s.st.W, s.st.H)
			}
			s.list, s.ok = l, true
		}
		if want(s) {
			return s
		}
	}
	r.t.Fatalf("no input state with %s", what)
	return said{}
}

func (r *screenRig) stats(what string, want func(streamer.Stats) bool) streamer.Stats {
	r.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r.alive()
		typ, p := r.next(pcctl.TypeStats, pcctl.TypeStop)
		if typ == pcctl.TypeStop {
			r.t.Fatalf("waiting for %s: the session stopped: %s", what, p)
		}
		var st streamer.Stats
		_ = json.Unmarshal(p, &st)
		if want(st) {
			return st
		}
	}
	r.t.Fatalf("no stats with %s", what)
	return streamer.Stats{}
}

// A session on a PC with two screens that never asks for one: the main screen, one encoder,
// generation 1, exactly as before the PC could show another; the only news is the list.
func TestASessionThatNeverAsksStaysOnTheMainScreen(t *testing.T) {
	src := newTwoScreens()
	r := newScreenRig(t, src, nil)
	if h := r.hello(); h.Outputs != 1 || h.Gen != 1 || h.W != 320 {
		t.Fatalf("hello %+v", h)
	}
	s := r.state("the first list", func(s said) bool { return s.ok })
	if s.list.Shown != 1 || s.list.Why != screens.WhyStart || len(s.list.Outputs) != 2 || s.st.Gen != 1 {
		t.Fatalf("%+v", s)
	}
	// pointer moves of a session that never changed screen: applied, by the injector's own word,
	// and the monitor count is not read for them
	asked := monitorsAsked.Load()
	for i := 0; i < 8; i++ {
		ch, msg := r.seal.Seal(input.Event{Kind: input.KindButton, Gen: 1, X: uint16(10 + i), Y: 10, Button: input.BtnLeft, Down: i%2 == 0})
		fwd, _, _, res := r.gate.Check(ch, msg, time.Now())
		if fwd == nil {
			t.Fatal(res)
		}
		_ = r.srv.Write(pcctl.TypeInput, fwd)
	}
	st := r.stats("two seconds of frames", func(st streamer.Stats) bool { return st.Frames > 60 })
	if st.Input == nil || st.Input.Results["applied"] != 8 {
		t.Fatalf("the clicks: %+v", st.Input)
	}
	if n := monitorsAsked.Load() - asked; n != 0 {
		t.Fatalf("the monitor count was read %d times in a session that never changed screen", n)
	}
	if st.Resizes != 0 || st.ScreenSwitches != 0 || st.ScreenLost != 0 || st.ScreenMoved != 0 || st.ScreenAsks != 0 {
		t.Fatalf("stats %+v", st)
	}
	if m := r.encs.made(); len(m) != 1 {
		t.Fatalf("%d encoders", len(m))
	}
	src.mu.Lock()
	wishes := src.wishes
	src.mu.Unlock()
	if wishes != 0 {
		t.Fatal("the capture was asked for a screen nobody asked for")
	}
}

// A source that lists no screens (every source before this, and the generator): no list in the
// hello or in any state, and nothing else of the session differs.
func TestASourceWithoutScreensSaysNone(t *testing.T) {
	r := &screenRig{encs: &encoders{}}
	r.prig = newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewInjector = func() (input.Injector, error) { return nilInj{}, nil }
		cfg.NewEncoder = r.encs.make
		cfg.NoticeOptional = true
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	if h := r.hello(); h.Outputs != 0 {
		t.Fatalf("hello %+v", h)
	}
	_, p := r.next(pcctl.TypeInputState)
	if bytes.Contains(p, []byte(`"out"`)) {
		t.Fatalf("a state with a list: %s", p)
	}
	st := r.stats("a second of frames", func(st streamer.Stats) bool { return st.Frames > 30 })
	if st.ScreenSwitches+st.ScreenLost+st.ScreenMoved+st.ScreenAsks+st.ScreenCalms != 0 || len(r.encs.made()) != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// The technician asks for the other screen, which has the SAME size. The generation, the list
// that says which screen is shown and the frame it starts at arrive in ONE message, and that
// message is out before the encoder of the new screen exists (so before any frame of it).
func TestAnAskedScreenIsHandedOverBeforeItIsEncoded(t *testing.T) {
	src := newTwoScreens()
	building := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	encs := &encoders{}
	r := newScreenRig(t, src, func(pref byte, c media.EncoderConfig) (media.Encoder, error) {
		if len(encs.made()) == 1 {
			encs.mu.Lock()
			encs.cfgs = append(encs.cfgs, c)
			encs.pref = append(encs.pref, pref)
			encs.mu.Unlock()
			close(building)
			<-release
			return synth.NewFakeEncoder(media.H264, c), nil
		}
		return encs.make(pref, c)
	})
	r.encs = encs
	r.hello()
	first := r.state("the first list", func(s said) bool { return s.ok })
	r.ask(2)
	select {
	case <-building:
	case <-time.After(6 * time.Second):
		t.Fatal("no encoder was made for the new screen")
	}
	// the encoder is still being built: the hand-over is already on the wire
	now := r.state("screen 2 shown", func(s said) bool { return s.ok && s.list.Shown == 2 })
	if now.st.Gen == first.st.Gen {
		t.Fatalf("the generation did not move: %+v", now.st)
	}
	if now.list.Why != screens.WhyAsked || now.st.W != 320 || now.st.H != 180 {
		t.Fatalf("%+v", now)
	}
	if now.list.FirstTS == first.list.FirstTS || !screens.AtOrAfter(now.list.FirstTS, first.list.FirstTS) {
		t.Fatalf("first_ts %d after %d", now.list.FirstTS, first.list.FirstTS)
	}
	once.Do(func() { close(release) })
	st := r.stats("the switch counted", func(st streamer.Stats) bool { return st.ScreenSwitches == 1 })
	if st.Resizes != 0 || st.ScreenLost != 0 || st.W != 320 {
		t.Fatalf("stats %+v", st)
	}
	m := r.encs.made()
	if len(m) != 2 || m[1].W != 320 || m[1].H != 180 {
		t.Fatalf("encoders %+v: a screen of the same size still gets its own", m)
	}
}

// No state carries the new generation without the list of the new screen: read every state from
// the request on.
func TestNoStateHasTheNewGenerationWithTheOldScreen(t *testing.T) {
	src := newTwoScreens()
	r := newScreenRig(t, src, nil)
	r.hello()
	first := r.state("the first list", func(s said) bool { return s.ok })
	r.ask(2)
	r.state("screen 2 shown", func(s said) bool {
		if s.st.Gen != first.st.Gen && (!s.ok || s.list.Shown != 2) {
			t.Fatalf("generation %d said with %+v", s.st.Gen, s.list)
		}
		return s.ok && s.list.Shown == 2
	})
}

// The request for a screen that is not there, and for the one already shown.
func TestARequestForNoScreenAndForTheSameScreen(t *testing.T) {
	src := newTwoScreens()
	r := newScreenRig(t, src, nil)
	r.hello()
	r.state("the first list", func(s said) bool { return s.ok })
	r.ask(9) // not in the list
	r.ask(1) // the one shown
	var acks []input.Ack
	deadline := time.Now().Add(5 * time.Second)
	for len(acks) < 2 && time.Now().Before(deadline) {
		r.alive()
		_, p := r.next(pcctl.TypeAck)
		acks = append(acks, input.ParseAcks(p)...)
	}
	if len(acks) != 2 || acks[0].Result != input.NoOutput || acks[1].Result != input.Applied {
		t.Fatalf("acks %+v", acks)
	}
	st := r.stats("a second of frames", func(st streamer.Stats) bool { return st.Frames > 30 })
	if st.ScreenAsks != 0 || st.ScreenSwitches != 0 || len(r.encs.made()) != 1 {
		t.Fatalf("something moved: %+v, %d encoders", st, len(r.encs.made()))
	}
}

// The shown screen is unplugged: back to the main one, said as lost, under a new generation, and
// the session goes on.
func TestTheShownScreenIsUnplugged(t *testing.T) {
	src := newTwoScreens()
	r := newScreenRig(t, src, nil)
	r.hello()
	r.state("the first list", func(s said) bool { return s.ok })
	r.ask(2)
	two := r.state("screen 2 shown", func(s said) bool { return s.ok && s.list.Shown == 2 })
	src.unplug()
	back := r.state("the main screen again", func(s said) bool { return s.ok && s.list.Shown == 1 && s.st.Gen != two.st.Gen })
	if back.list.Why != screens.WhyLost || len(back.list.Outputs) != 1 {
		t.Fatalf("%+v", back.list)
	}
	st := r.stats("the loss counted", func(st streamer.Stats) bool { return st.ScreenLost == 1 })
	if st.Resizes != 0 || len(r.encs.made()) != 3 {
		t.Fatalf("stats %+v, %d encoders", st, len(r.encs.made()))
	}
	// the screen is gone: asking for it again is refused (after the gap between two changes)
	gap := time.Now().Add(input.SwitchGap + 200*time.Millisecond)
	r.stats("the gap", func(streamer.Stats) bool { return time.Now().After(gap) })
	r.ask(2)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.alive()
		_, p := r.next(pcctl.TypeAck)
		for _, a := range input.ParseAcks(p) {
			if a.Result == input.NoOutput {
				return
			}
		}
	}
	t.Fatal("the request for the unplugged screen was not refused")
}

// Screens that flap (a loose cable, a dock): more unasked changes in a minute than
// MaxUnaskedPerMinute never end the session. It waits for them to hold still and goes on.
func TestFlappingScreensDoNotEndTheSession(t *testing.T) {
	src := newTwoScreens()
	r := newScreenRig(t, src, nil)
	r.hello()
	r.state("the first list", func(s said) bool { return s.ok })
	src.mu.Lock()
	src.flap = streamer.MaxUnaskedPerMinute + 3
	src.mu.Unlock()
	st := r.stats("the calm", func(st streamer.Stats) bool { return st.ScreenCalms == 1 })
	frames := st.Frames
	// while the screens are calming down a request is refused as busy
	r.ask(2)
	busy := false
	deadline := time.Now().Add(1500 * time.Millisecond)
	for !busy && time.Now().Before(deadline) {
		r.alive()
		_, p := r.next(pcctl.TypeAck)
		for _, a := range input.ParseAcks(p) {
			busy = busy || a.Result == input.Busy
		}
	}
	if !busy {
		t.Fatal("a request during the calm was not answered busy")
	}
	// then the picture comes back, on the main screen, in the same session
	st = r.stats("frames again", func(st streamer.Stats) bool { return st.Frames > frames+30 })
	if st.ScreenCalms != 1 || st.Resizes != 0 {
		t.Fatalf("stats %+v", st)
	}
	// and a screen can be asked for again
	r.ask(2)
	if s := r.state("screen 2 after the calm", func(s said) bool { return s.ok && s.list.Shown == 2 }); s.list.Why != screens.WhyAsked {
		t.Fatalf("%+v", s.list)
	}
}

// The largest input state the PC can send (sixteen screens, the longest words) stays under the
// 512 bytes a server from before the list takes (it drops a longer state whole, and with it the
// generation and the size).
func TestTheLargestInputStateFitsAnOlderServer(t *testing.T) {
	l := screens.List{Shown: 16, Why: screens.WhyChanged, FirstTS: 0xffffffff}
	for i := 0; i < screens.MaxOutputs; i++ {
		l.Outputs = append(l.Outputs, screens.Output{ID: uint8(i + 1), Main: i == 0, X: int32(i%4)*4000 - 8000, Y: int32(i/4)*4000 - 8000, W: 3840, H: 2160})
	}
	out := screens.Text(l)
	if out == "" {
		t.Fatal("no text")
	}
	st := pcctl.InputState{Desktop: "Screen-saver-desktop-with-a-long-name", Secure: true, Gen: 65535, Layout: "ZZZ FFFF",
		SAS: "services_and_ease", Hold: "click", W: 16384, H: 16384, Out: out}
	if n := len(st.Marshal()); n > 512 {
		t.Fatalf("%d bytes", n)
	}
}
