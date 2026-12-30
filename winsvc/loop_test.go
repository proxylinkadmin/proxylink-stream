// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeWindows is loopHost: the console session as the test sets it, and Start as Windows answers it.
type fakeWindows struct {
	console uint32
	refuse  func(sid uint32) error // nil = every start works
	pid     uint32
	all     []*fakeWorker
	tries   int
	deaf    bool // its workers do not leave when told to
}

type fakeWorker struct {
	sid, pid, code uint32
	exited         bool
	ended          int // End calls: the worker killed and its job closed
	left           int // Leave calls
	deaf           bool
}

func (w *fakeWorker) Session() uint32        { return w.sid }
func (w *fakeWorker) Pid() uint32            { return w.pid }
func (w *fakeWorker) Exited() (uint32, bool) { return w.code, w.exited }
func (w *fakeWorker) Leave()                 { w.left++; w.exited = w.exited || !w.deaf }
func (w *fakeWorker) End()                   { w.ended++ }

func (h *fakeWindows) Console() uint32 { return h.console }

func (h *fakeWindows) Start(sid uint32) (loopWorker, error) {
	h.tries++
	if h.refuse != nil {
		if err := h.refuse(sid); err != nil {
			return nil, err
		}
	}
	h.pid++
	w := &fakeWorker{sid: sid, pid: h.pid, deaf: h.deaf}
	h.all = append(h.all, w)
	return w, nil
}

func (h *fakeWindows) running() (up []*fakeWorker) {
	for _, w := range h.all {
		if w.ended == 0 {
			up = append(up, w)
		}
	}
	return up
}

type loopRun struct {
	*serviceLoop
	h   *fakeWindows
	now time.Time
	log []string
}

func newLoopRun(console uint32) *loopRun {
	r := &loopRun{h: &fakeWindows{console: console}, now: t0s}
	r.serviceLoop = newServiceLoop(r.h, &HealthBoard{}, func(f string, a ...any) { r.log = append(r.log, fmt.Sprintf(f, a...)) })
	return r
}

// run looks every 2 s for d, as Execute does, and stops at the first exit code.
func (r *loopRun) run(d time.Duration) uint32 {
	for end := r.now.Add(d); r.now.Before(end); r.now = r.now.Add(2 * time.Second) {
		if code := r.step(r.now); code != 0 {
			return code
		}
	}
	return 0
}

type fakeSweeper struct {
	looks    []uint32
	finished int
	clean    bool
	worker   func() int // how many workers run
	running  int        // when it was finished
}

func (s *fakeSweeper) Look(_ time.Time, console uint32) { s.looks = append(s.looks, console) }
func (s *fakeSweeper) Finish(most time.Duration) bool {
	s.finished, s.running = s.finished+1, s.worker()
	return s.clean && most > 0 && most <= 10*time.Second // Uninstall waits 10 s for the stop
}

// What a paste left is looked for from the start on, whoever is at the console, also while no worker may start; and once
// more, for all of it, when the service ends, after its worker.
func TestTheServiceLooksForWhatAPasteLeft(t *testing.T) {
	for _, clean := range []bool{true, false} {
		r := newLoopRun(1)
		r.h.refuse = func(uint32) error { return errDenied }
		s := &fakeSweeper{clean: clean, worker: func() int { return len(r.h.running()) }}
		r.pastes = s
		for _, sid := range []uint32{1, NoSession, 2} {
			r.h.console = sid
			r.step(r.now)
		}
		if fmt.Sprint(s.looks) != "[1 2]" {
			t.Errorf("looked at %v", s.looks)
		}
		r.h.refuse = nil
		r.run(time.Minute)
		if len(r.h.running()) != 1 {
			t.Fatal("the test needs a worker")
		}
		r.stop()
		r.stop() // Execute's defer
		if s.finished != 1 || s.running != 0 {
			t.Errorf("finished %d times, with %d workers", s.finished, s.running)
		}
		if said := strings.Contains(strings.Join(r.log, "\n"), "may still be on this PC"); said == clean {
			t.Errorf("clean %v: %q", clean, r.log)
		}
	}
}

var errDenied = errors.New("AssignProcessToJobObject: Access is denied.")

// A test PC: the first user's worker, then another user at the console.
func TestTheWorkerFollowsTheConsole(t *testing.T) {
	r := newLoopRun(1)
	for i, sid := range []uint32{1, 2, 1, 3} { // sign-in, another user, back, the sign-in screen of a new session
		r.h.console = sid
		old := r.h.running()
		r.step(r.now)
		if i > 0 && (len(old) != 1 || old[0].left != 1) {
			t.Fatalf("console -> %d: the old worker was not told to leave at the first look", sid)
		}
		if code := r.run(10 * time.Second); code != 0 {
			t.Fatalf("console -> %d: gave up with %d", sid, code)
		}
		up := r.h.running()
		if len(up) != 1 || up[0].sid != sid {
			t.Fatalf("console -> %d: running %+v", sid, up)
		}
		r.run(20 * time.Minute)
	}
	if len(r.h.all) != 4 {
		t.Fatalf("%d workers for 4 console sessions", len(r.h.all))
	}
}

func TestNoConsoleSessionNoWorker(t *testing.T) {
	r := newLoopRun(1)
	r.run(time.Minute)
	r.h.console = NoSession
	r.run(time.Hour)
	if len(r.h.running()) != 0 || r.h.tries != 1 {
		t.Fatalf("with no console session: %d running, %d starts", len(r.h.running()), r.h.tries)
	}
	r.h.console = 2
	r.run(10 * time.Second)
	if up := r.h.running(); len(up) != 1 || up[0].sid != 2 {
		t.Fatalf("the console is back: %+v", up)
	}
}

// Held keys: the old worker is told to leave, once, and lets go itself. One that does not leave is ended
// after LeaveWait, and the new worker comes no later for it. Neither is a quick end.
func TestAWorkerThatLostTheConsoleLeavesFirst(t *testing.T) {
	var took [2]time.Duration
	for i, deaf := range []bool{false, true} {
		r := newLoopRun(1)
		r.h.deaf = deaf
		r.run(10 * time.Second)
		w := r.h.all[0]
		r.h.console = 2
		at := r.now
		r.step(r.now)
		if w.left != 1 || w.ended != 0 {
			t.Fatalf("deaf %v, the first look: told %d times, ended %d times", deaf, w.left, w.ended)
		}
		r.step(r.now.Add(LeaveWait - time.Millisecond)) // Windows' notices make looks come at any time
		if want := map[bool]int{false: 1, true: 0}[deaf]; w.ended != want {
			t.Fatalf("deaf %v, before LeaveWait: ended %d times, want %d", deaf, w.ended, want)
		}
		for len(r.h.all) < 2 && r.now.Sub(at) < time.Minute {
			r.run(2 * time.Second)
		}
		took[i] = r.now.Sub(at)
		if w.left != 1 || w.ended != 1 || len(r.h.running()) != 1 || r.h.running()[0].sid != 2 {
			t.Fatalf("deaf %v: told %d, ended %d, running %+v", deaf, w.left, w.ended, r.h.running())
		}
		if q, _ := r.board.Answer(at.Add(10 * time.Second)); q != 0 || r.pol.Quick() != 0 {
			t.Fatalf("deaf %v: the new worker is told of %d quick ends, the policy counts %d", deaf, q, r.pol.Quick())
		}
	}
	if took[0] != took[1] || took[0] > 8*time.Second {
		t.Fatalf("the new worker came after %s, after %s when the old one did not leave", took[0], took[1])
	}
}

// The console comes back while the worker is leaving: that worker still goes, and a new one comes.
func TestTheConsoleComesBackWhileTheWorkerLeaves(t *testing.T) {
	r := newLoopRun(1)
	r.h.deaf = true
	r.run(10 * time.Second)
	r.h.console = 2
	r.step(r.now)
	r.h.console = 1
	r.run(20 * time.Second)
	if up := r.h.running(); len(r.h.all) != 2 || len(up) != 1 || up[0] != r.h.all[1] || up[0].sid != 1 || r.h.all[0].left != 1 {
		t.Fatalf("%d workers, running %+v", len(r.h.all), up)
	}
}

// A start Windows refuses never ends the service: slower and slower, then every 5 minutes, one line each.
func TestRefusedStartsNeverEndTheService(t *testing.T) {
	r := newLoopRun(1)
	r.h.refuse = func(uint32) error { return errDenied }
	if code := r.run(10 * time.Minute); code != 0 || r.h.tries < r.pol.StartSlow || r.h.tries > r.pol.StartSlow+2 {
		t.Fatalf("after 10 minutes: code %d, %d tries", code, r.h.tries)
	}
	if l := r.log[r.pol.StartSlow-1]; !strings.Contains(l, "Access is denied") || !strings.Contains(l, "again in 5m0s") || !strings.Contains(l, "never stops trying") {
		t.Fatalf("the tenth line: %s", l)
	}
	before := r.h.tries
	if code := r.run(24 * time.Hour); code != 0 {
		t.Fatalf("a day later: gave up with %d", code)
	}
	if n := r.h.tries - before; n < 24*11 || n > 24*12 {
		t.Fatalf("%d tries in a day, want about 12 an hour", n)
	}
	if len(r.log) != r.h.tries {
		t.Fatalf("%d lines for %d tries", len(r.log), r.h.tries)
	}
}

// A fault that clears by itself: the service is still there and gets its worker, and the next fault
// begins with short waits again.
func TestAFaultThatClearsGetsAWorker(t *testing.T) {
	for _, fault := range []time.Duration{7 * time.Minute, time.Hour} {
		r := newLoopRun(1)
		clears := r.now.Add(fault)
		r.h.refuse = func(uint32) error {
			if r.now.Before(clears) {
				return errDenied
			}
			return nil
		}
		if code := r.run(fault); code != 0 || len(r.h.all) != 0 {
			t.Fatalf("%s: code %d, %d workers while Windows refuses", fault, code, len(r.h.all))
		}
		if code := r.run(5*time.Minute + 2*time.Second); code != 0 || len(r.h.running()) != 1 {
			t.Fatalf("%s: code %d, %d workers after it cleared", fault, code, len(r.h.running()))
		}
		r.run(2 * time.Minute)
		clears = r.now.Add(5 * time.Second)
		r.h.all[0].exited = true
		if r.run(12 * time.Second); len(r.h.running()) != 1 {
			t.Fatalf("%s: a short fault later: the old waits were not forgotten", fault)
		}
	}
}

// Slow because of one session: another one waits 1 minute at most, and a console that flaps does not
// turn the refusals into a try every few seconds.
func TestASessionChangeCutsTheSlowWait(t *testing.T) {
	r := newLoopRun(1)
	r.h.refuse = func(sid uint32) error {
		if sid == 1 {
			return errDenied
		}
		return nil
	}
	for !r.pol.StartsSlow() {
		r.run(2 * time.Second)
	}
	r.h.console = 2
	if r.run(time.Minute + 4*time.Second); len(r.h.running()) != 1 {
		t.Fatal("no worker a minute after the console changed")
	}

	r = newLoopRun(1)
	r.h.refuse = func(uint32) error { return errDenied }
	r.run(20 * time.Minute)
	before := r.h.tries
	for i := 0; i < 180; i++ { // an hour
		r.h.console = uint32(1 + i%2)
		r.run(20 * time.Second)
	}
	if n := r.h.tries - before; n > 61 {
		t.Fatalf("%d tries in an hour of a flapping console", n)
	}
}

// Refused in one session only: another console session gets its worker.
func TestAnotherSessionForgetsTheRefusedStarts(t *testing.T) {
	r := newLoopRun(1)
	r.h.refuse = func(sid uint32) error {
		if sid == 2 {
			return errDenied
		}
		return nil
	}
	for i := 0; i < 5; i++ { // 5 times nearly long enough to give up
		r.h.console = 2
		if code := r.run(4 * time.Minute); code != 0 {
			t.Fatalf("round %d: gave up", i)
		}
		r.h.console = 1
		r.run(20 * time.Minute)
		if up := r.h.running(); len(up) != 1 || up[0].sid != 1 {
			t.Fatalf("round %d: back in session 1: %+v", i, up)
		}
	}
}

// Single refusals far apart never add up.
func TestAStartThatWorksForgetsTheRefusedOnes(t *testing.T) {
	r := newLoopRun(1)
	n := 0
	r.h.refuse = func(uint32) error {
		if n++; n%2 == 1 {
			return errDenied
		}
		return nil
	}
	for i := 0; i < 30; i++ {
		if code := r.run(5 * time.Minute); code != 0 {
			t.Fatalf("round %d: gave up with %d", i, code)
		}
		up := r.h.running()
		if len(up) != 1 {
			t.Fatalf("round %d: %d workers", i, len(up))
		}
		up[0].exited = true
	}
}

// A worker that ends by itself: its job is closed too, and six quick ends stop the service.
func TestQuickEndsStillStopTheService(t *testing.T) {
	r := newLoopRun(1)
	for i := 0; i < 1000; i++ {
		if code := r.run(2 * time.Second); code != 0 {
			if code != exitQuickEnds || len(r.h.all) != r.pol.GiveUp || len(r.h.running()) != 0 {
				t.Fatalf("code %d after %d workers, %d left", code, len(r.h.all), len(r.h.running()))
			}
			return
		}
		for _, w := range r.h.running() {
			w.exited, w.code = true, 1
		}
	}
	t.Fatal("never gave up")
}
