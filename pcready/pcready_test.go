// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
)

// fakes: every check answers what the test set, and counts how often it was asked.
type fakes struct {
	now              time.Time
	quick            uint8
	healthy          uint16
	svcErr, conErr   error
	encErr           error
	svcN, conN, encN int
	busy             bool
	hung             uint8
}

func (f *fakes) tracker() *Tracker {
	t := New(Checks{
		Service: func() (uint8, uint16, uint8, error) { f.svcN++; return f.quick, f.healthy, f.hung, f.svcErr },
		Console: func() error { f.conN++; return f.conErr },
		Encoder: func() error { f.encN++; return f.encErr },
	})
	t.Now = func() time.Time { return f.now }
	t.Busy = func() bool { return f.busy }
	return t
}

func newFakes() *fakes { return &fakes{now: time.Unix(1_800_000_000, 0), healthy: 60} }

func changed(t *Tracker) bool {
	select {
	case <-t.Changes():
		return true
	default:
		return false
	}
}

var notKnown = pcstatus.Word{Ready: false, QuickEnds: UnknownQuick, Healthy: HealthySeconds}

func TestNothingAskedYetIsNotReady(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	if w := tr.Word(); w != notKnown {
		t.Fatalf("before any pass: %+v", w)
	}
	var none *Tracker
	if w := none.Word(); w != notKnown {
		t.Fatalf("no tracker: %+v", w)
	}
	none.SessionFailed("x") // and the session hooks are safe without one
	none.SessionProved()
	if _, ok := pcstatus.Parse(notKnown.Marshal()); !ok {
		t.Fatal("the unknown word is not a word the server takes")
	}
}

func TestReadyOnlyWhenAllThreeHold(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	if w := tr.Word(); w != (pcstatus.Word{Ready: true, QuickEnds: 0, Healthy: 60}) || tr.Why() != "" || !changed(tr) {
		t.Fatalf("all three hold: %+v %q", w, tr.Why())
	}
	if f.encN != 1 {
		t.Fatalf("encoder asked %d times", f.encN)
	}
	// the encoder's answer stands: later passes ask only the cheap two
	for i := 0; i < 5; i++ {
		f.now = f.now.Add(5 * time.Second)
		tr.Refresh()
	}
	if f.encN != 1 || f.svcN != 6 || f.conN != 6 || changed(tr) {
		t.Fatalf("asked: encoder %d, service %d, console %d", f.encN, f.svcN, f.conN)
	}
	if !tr.Word().Ready {
		t.Fatal("no longer ready with nothing changed")
	}
}

func TestEachFailingCheckAloneIsNotReady(t *testing.T) {
	no := errors.New("no")
	for name, set := range map[string]func(*fakes){
		"service":             func(f *fakes) { f.svcErr = no },
		"console":             func(f *fakes) { f.conErr = no },
		"encoder":             func(f *fakes) { f.encErr = no },
		"healthy mark 0":      func(f *fakes) { f.healthy = 0 },
		"healthy mark 3601":   func(f *fakes) { f.healthy = 3601 },
		"service and console": func(f *fakes) { f.svcErr, f.conErr = no, no },
	} {
		f := newFakes()
		set(f)
		tr := f.tracker()
		tr.Refresh()
		w := tr.Word()
		if w.Ready || tr.Why() == "" {
			t.Errorf("%s fails: %+v %q", name, w, tr.Why())
		}
		if _, ok := pcstatus.Parse(w.Marshal()); !ok {
			t.Errorf("%s: the word %+v is not one the server takes", name, w)
		}
		if strings.HasPrefix(name, "service") || strings.HasPrefix(name, "healthy") {
			// the service's answer is not known: never "0 quick ends"
			if w.QuickEnds != UnknownQuick || w.Healthy != HealthySeconds {
				t.Errorf("%s: %+v, want the unknown count and our own mark", name, w)
			}
		}
	}
}

func TestMissingChecksAreNotReady(t *testing.T) {
	ok := func() error { return nil }
	svc := func() (uint8, uint16, uint8, error) { return 0, 60, 0, nil }
	for name, c := range map[string]Checks{
		"none":       {},
		"no service": {Console: ok, Encoder: ok},
		"no console": {Service: svc, Encoder: ok},
		"no encoder": {Service: svc, Console: ok},
	} {
		tr := New(c)
		tr.Refresh()
		if tr.Word().Ready {
			t.Errorf("%s: ready", name)
		}
	}
}

func TestTheEncoderIsNotStartedWhenTheCheapChecksFail(t *testing.T) {
	f := newFakes()
	f.conErr = errors.New("another session has the console")
	tr := f.tracker()
	tr.Refresh()
	if f.encN != 0 {
		t.Fatal("an encoder was started on a PC that is not in the console session")
	}
	f.conErr = nil
	f.busy = true // a session runs: never beside it
	tr.Refresh()
	if f.encN != 0 || tr.Word().Ready {
		t.Fatalf("probed beside a session (%d) or ready without an answer", f.encN)
	}
	f.busy = false
	tr.Refresh()
	if f.encN != 1 || !tr.Word().Ready {
		t.Fatal("not asked once the session was over")
	}
}

func TestQuickEndsAreTheServicesWord(t *testing.T) {
	f := newFakes()
	f.quick, f.healthy = 3, 90
	tr := f.tracker()
	tr.Refresh()
	// Every check holds, but the service counts quick ends: the count is
	// said as it is and the PC is NOT ready. The encoder was asked all the same.
	if w := tr.Word(); w != (pcstatus.Word{Ready: false, QuickEnds: 3, Healthy: 90}) {
		t.Fatalf("%+v", w)
	}
	if !strings.Contains(tr.Why(), "3 quick ends") || f.encN != 1 {
		t.Fatalf("why %q, encoder asked %d times", tr.Why(), f.encN)
	}
	changed(tr)
	f.quick = 0
	tr.Refresh()
	if w := tr.Word(); w != (pcstatus.Word{Ready: true, QuickEnds: 0, Healthy: 90}) || !changed(tr) {
		t.Fatalf("the count going back to 0 was not said: %+v", w)
	}
}

// The whole timeline as the server hears it: a worker started after quick
// ends says the unknown word at 0 s, "not ready, N" at 35 s and "ready, 0" at 60 s (the service
// answers 0 from then on, and the first ready of a connection is not held). A `ready` is never followed by a not-ready word: that is what the server
// reads as "a worker restarted under this connection" (60 s more), and before this
// fix it happened to every such worker at 60 s (ready at 95 s, offerable at about 155 s).
func TestAfterQuickEndsReadyIsSaidOnceAndNeverTakenBack(t *testing.T) {
	f := newFakes()
	f.quick = 2
	tr := f.tracker()
	start := f.now
	var p Pacer
	type said struct {
		at time.Duration
		w  pcstatus.Word
	}
	var heard []said
	say := func() {
		w, _ := p.Next(f.now, tr.Word())
		if len(heard) == 0 || heard[len(heard)-1].w != w {
			heard = append(heard, said{f.now.Sub(start), w})
		}
	}
	say() // the first keep-alive of the connection, before any pass
	for f.now.Sub(start) < 3*time.Minute {
		if f.now.Sub(start) >= time.Minute {
			f.quick = 0 // the worker lived the healthy mark (winsvc.HealthBoard)
		}
		tr.Refresh()
		say()
		f.now = f.now.Add(5 * time.Second)
	}
	want := []said{
		{0, notKnown},
		{35 * time.Second, pcstatus.Word{Ready: false, QuickEnds: 2, Healthy: 60}},
		{60 * time.Second, pcstatus.Word{Ready: true, QuickEnds: 0, Healthy: 60}},
	}
	if len(heard) != len(want) {
		t.Fatalf("the server heard %+v", heard)
	}
	for i := range want {
		if heard[i] != want[i] {
			t.Fatalf("change %d: %+v, want %+v (all: %+v)", i, heard[i], want[i], heard)
		}
	}
}

func TestAStaleWordIsNotSaid(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	f.now = f.now.Add(DefaultStale)
	if !tr.Word().Ready {
		t.Fatal("stale too early")
	}
	f.now = f.now.Add(time.Second) // the pass is stuck (a hung encoder check, a silent service)
	if w := tr.Word(); w != notKnown {
		t.Fatalf("a word older than Stale: %+v", w)
	}
	f.now = f.now.Add(-time.Hour) // the clock went back: not known either
	if w := tr.Word(); w != notKnown {
		t.Fatalf("a word from the future: %+v", w)
	}
}

func TestASessionErrorTakesReadyBackAndTheEncoderWaits(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	changed(tr)
	tr.SessionFailed("encoder: desktop duplication lost")
	if w := tr.Word(); w.Ready || !changed(tr) || !strings.Contains(tr.Why(), "desktop duplication") {
		t.Fatalf("after a failed session: %+v %q", w, tr.Why())
	}
	// not asked again before RetryMin, however many passes
	for i := 0; i < 11; i++ {
		f.now = f.now.Add(5 * time.Second)
		tr.Refresh()
	}
	if f.encN != 1 || tr.Word().Ready {
		t.Fatalf("asked again after %s (%d) or ready", 55*time.Second, f.encN)
	}
	f.now = f.now.Add(5 * time.Second)
	f.encErr = errors.New("still broken")
	tr.Refresh()
	if f.encN != 2 || tr.Word().Ready {
		t.Fatal("not asked at RetryMin")
	}
	// the wait doubles: 2 min now
	f.now = f.now.Add(119 * time.Second)
	tr.Refresh()
	if f.encN != 2 {
		t.Fatal("asked before the doubled wait")
	}
	f.now = f.now.Add(time.Second)
	f.encErr = nil
	tr.Refresh()
	if f.encN != 3 || !tr.Word().Ready {
		t.Fatalf("a passing check did not give ready back (%d)", f.encN)
	}
}

func TestTheRetryWaitIsCapped(t *testing.T) {
	f := newFakes()
	f.encErr = errors.New("no")
	tr := f.tracker()
	var gaps []time.Duration
	last, n := f.now, 0
	for i := 0; i < 20000 && len(gaps) < 8; i++ {
		tr.Refresh()
		if f.encN != n {
			gaps, last, n = append(gaps, f.now.Sub(last)), f.now, f.encN
		}
		f.now = f.now.Add(time.Second)
	}
	want := []time.Duration{0, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i := range want {
		if gaps[i] != want[i] {
			t.Fatalf("gaps %v, want %v", gaps, want)
		}
	}
}

func TestASessionThatSentFramesProvesTheEncoder(t *testing.T) {
	f := newFakes()
	f.encErr = errors.New("the check itself fails here")
	tr := f.tracker()
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("ready over a failed check")
	}
	tr.SessionProved()
	if tr.Word().Ready {
		t.Fatal("ready before a pass asked the service and the console again")
	}
	tr.Refresh()
	if !tr.Word().Ready || f.encN != 1 {
		t.Fatalf("a proving session did not count (%d encoder checks)", f.encN)
	}
}

func TestAFailureDuringAPassIsNotOverwritten(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	// the session fails while the pass is asking the console
	tr.c.Console = func() error { tr.SessionFailed("encoder: device removed"); return nil }
	f.now = f.now.Add(5 * time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("a pass that began before the failure said ready after it")
	}
}

type probeEnc struct {
	media.Encoder
	after  int
	n      int
	err    error
	closed *bool
}

func (e *probeEnc) Name() string { return "probe-fake" }
func (e *probeEnc) Close() error { *e.closed = true; return nil }
func (e *probeEnc) Encode(*media.Frame) (*media.EncodedFrame, error) {
	if e.n++; e.err != nil {
		return nil, e.err
	}
	if e.n <= e.after {
		return nil, nil
	}
	return &media.EncodedFrame{Data: []byte{1}}, nil
}

func TestEncoderProbe(t *testing.T) {
	cfg := media.EncoderConfig{W: ProbeW, H: ProbeH, FPS: 30}
	frame := media.NewFrame(64, 64)
	next := func() (*media.Frame, error) { return frame, nil }
	var closed bool
	open := func(e *probeEnc) func(media.EncoderConfig) (media.Encoder, error) {
		return func(c media.EncoderConfig) (media.Encoder, error) {
			if c != cfg {
				t.Fatalf("config %+v", c)
			}
			e.closed = &closed
			return e, nil
		}
	}
	if err := EncoderProbe(open(&probeEnc{after: 3}), next, cfg)(); err != nil || !closed {
		t.Fatalf("an encoder that holds back 3 pictures: %v, closed %v", err, closed)
	}
	closed = false
	if err := EncoderProbe(open(&probeEnc{after: ProbeFrames}), next, cfg)(); err == nil || !closed {
		t.Fatalf("an encoder that gives nothing: %v, closed %v", err, closed)
	}
	if err := EncoderProbe(open(&probeEnc{err: errors.New("device lost")}), next, cfg)(); err == nil || !strings.Contains(err.Error(), "device lost") {
		t.Fatalf("an encode error: %v", err)
	}
	if err := EncoderProbe(func(media.EncoderConfig) (media.Encoder, error) { return nil, errors.New("no H.264") }, next, cfg)(); err == nil {
		t.Fatal("an encoder that does not open")
	}
	if err := EncoderProbe(func(media.EncoderConfig) (media.Encoder, error) { return nil, nil }, next, cfg)(); err == nil {
		t.Fatal("no encoder and no error")
	}
	if err := EncoderProbe(func(media.EncoderConfig) (media.Encoder, error) { panic("driver") }, next, cfg)(); err == nil {
		t.Fatal("a panic in the encoder is not ready, and not a crash of the worker")
	}
	if err := EncoderProbe(open(&probeEnc{}), func() (*media.Frame, error) { return nil, errors.New("x") }, cfg)(); err == nil {
		t.Fatal("no picture")
	}
}
