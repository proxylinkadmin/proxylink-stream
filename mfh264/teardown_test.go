// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeMFT records the calls and plays a script of events. It stands for the
// ORDER only: what NVIDIA's transform really does is proven on a PC.
type fakeMFT struct {
	isAsync bool
	events  []fakeEv // handed out one per nextEvent; then "no event"
	calls   []string
	pullErr error
	drainE  error
}

type fakeEv struct {
	typ, status uint32
	err         error
}

func (f *fakeMFT) eventDriven() bool { return f.isAsync }
func (f *fakeMFT) rec(s string) error {
	f.calls = append(f.calls, s)
	return nil
}
func (f *fakeMFT) endOfStream() error { return f.rec("eos") }
func (f *fakeMFT) drain() error       { f.rec("drain"); return f.drainE }
func (f *fakeMFT) nextEvent() (uint32, uint32, bool, error) {
	if len(f.events) == 0 {
		return 0, 0, false, nil
	}
	e := f.events[0]
	f.events = f.events[1:]
	f.calls = append(f.calls, "event")
	return e.typ, e.status, e.err == nil, e.err
}
func (f *fakeMFT) pullDiscard() error    { f.rec("output"); return f.pullErr }
func (f *fakeMFT) flush() error          { return f.rec("flush") }
func (f *fakeMFT) endStreaming() error   { return f.rec("end-streaming") }
func (f *fakeMFT) shutdown() error       { return f.rec("shutdown") }
func (f *fakeMFT) release()              { f.rec("release") }
func (f *fakeMFT) shutdownObject() error { return f.rec("activate-shutdown") }
func (f *fakeMFT) releaseActivate()      { f.rec("activate-release") }

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time        { return c.t }
func (c *fakeClock) sleep(d time.Duration) { c.t = c.t.Add(d) }
func run(f *fakeMFT) (teardownResult, []string) {
	c := &fakeClock{t: time.Unix(0, 0)}
	var lines []string
	r := teardown(f, func(s string, a ...any) { lines = append(lines, s) }, c.now, c.sleep)
	return r, lines
}

var tail = []string{"end-streaming", "shutdown", "release", "activate-shutdown", "activate-release"}

func TestAsyncDrainsBeforeShutdownAndRelease(t *testing.T) {
	f := &fakeMFT{isAsync: true, events: []fakeEv{{typ: evHaveOutput}, {typ: evNeedInput}, {typ: evHaveOutput}, {typ: evDrainComplete}, {typ: evHaveOutput}}}
	r, _ := run(f)
	want := append([]string{"eos", "drain", "event", "output", "event", "event", "output", "event"}, tail...)
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls\n got %v\nwant %v", f.calls, want)
	}
	if !r.Drained || r.TimedOut || r.Flushed || r.Outputs != 2 || r.NeedInput != 1 {
		t.Fatalf("result %+v", r)
	}
	if len(f.events) != 1 {
		t.Fatal("events after DrainComplete must be left alone")
	}
}

func TestAsyncDrainTimesOutThenFlushes(t *testing.T) {
	f := &fakeMFT{isAsync: true, events: []fakeEv{{typ: evHaveOutput}}}
	r, _ := run(f)
	if !r.TimedOut || r.Drained || !r.Flushed {
		t.Fatalf("result %+v", r)
	}
	if r.Waited < drainWait || r.Waited > drainWait+5*time.Millisecond {
		t.Fatalf("waited %s, bound %s", r.Waited, drainWait)
	}
	got := f.calls[len(f.calls)-len(tail)-1:]
	if !reflect.DeepEqual(got, append([]string{"flush"}, tail...)) {
		t.Fatalf("after a timeout: %v", got)
	}
}

func TestAsyncErrorEventStopsDrainAndStillShutsDown(t *testing.T) {
	f := &fakeMFT{isAsync: true, events: []fakeEv{{typ: evError, status: 0x80004005}, {typ: evDrainComplete}}}
	r, _ := run(f)
	if r.Drained || !r.Flushed || len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "0x80004005") {
		t.Fatalf("result %+v", r)
	}
	if !reflect.DeepEqual(f.calls[len(f.calls)-len(tail):], tail) {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestAsyncGetEventFailureAndDrainRefused(t *testing.T) {
	f := &fakeMFT{isAsync: true, events: []fakeEv{{err: errors.New("HRESULT 0xC00D3E85")}}}
	r, _ := run(f)
	if r.Drained || !r.Flushed || len(r.Errors) != 1 {
		t.Fatalf("GetEvent failure: %+v", r)
	}
	f = &fakeMFT{isAsync: true, drainE: errors.New("refused")}
	r, _ = run(f)
	want := append([]string{"eos", "drain", "flush"}, tail...)
	if !reflect.DeepEqual(f.calls, want) || r.Waited != 0 {
		t.Fatalf("drain refused: no waiting, calls %v", f.calls)
	}
}

func TestOutputErrorWhileDrainingStops(t *testing.T) {
	f := &fakeMFT{isAsync: true, pullErr: errors.New("E_UNEXPECTED"), events: []fakeEv{{typ: evHaveOutput}, {typ: evDrainComplete}}}
	r, _ := run(f)
	if r.Drained || r.Outputs != 1 || !r.Flushed {
		t.Fatalf("result %+v", r)
	}
}

func TestSyncNeverWaitsForEvents(t *testing.T) {
	f := &fakeMFT{}
	r, _ := run(f)
	want := append([]string{"eos", "flush"}, tail...)
	if !reflect.DeepEqual(f.calls, want) || r.Waited != 0 {
		t.Fatalf("calls %v", f.calls)
	}
}

// The log line comes BEFORE each step, so a crash inside a step names it.
func TestLogNamesEachStepBeforeIt(t *testing.T) {
	f := &fakeMFT{isAsync: true, events: []fakeEv{{typ: evDrainComplete}}}
	_, lines := run(f)
	want := []string{"end of stream, drain", "drained after", "end streaming", "shutdown", "release", "activate shutdown", "done"}
	if len(lines) != len(want) {
		t.Fatalf("lines %q", lines)
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Fatalf("line %d %q, want %q", i, lines[i], w)
		}
	}
}
