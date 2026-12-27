// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"strings"
	"testing"
	"time"
)

// A capture that HANGS ends the worker (the session watchdog, exit 3)
// before it can say CaptureFailed. The service counts such workers in a row and says the count
// with its health answer; a new worker starts its capture hold from it. Before the fix a new
// worker knew nothing: ready at the first pass, every time, never doubling. Now the first hang
// holds nothing, the doubling starts at the second in a row.
func TestAWorkerAfterHungOnesHoldsReadyOffDoubling(t *testing.T) {
	want := []time.Duration{0, 0, 1, 2, 4, 8, 15, 15}
	for hung, w := range want {
		f := newFakes()
		f.hung = uint8(hung)
		tr := f.tracker()
		t0 := f.now
		tr.Refresh()
		for !tr.Word().Ready {
			if hung > 1 && !strings.HasPrefix(tr.Why(), "capture: ") {
				t.Fatalf("%d hung before: why %q", hung, tr.Why())
			}
			f.now = f.now.Add(5 * time.Second)
			tr.Refresh()
			if f.now.Sub(t0) > time.Hour {
				t.Fatalf("%d hung before: never ready", hung)
			}
		}
		if got := f.now.Sub(t0); got != w*time.Minute {
			t.Fatalf("a worker after %d hung ones said ready after %s, want %d min", hung, got, w)
		}
	}
	// 255 ("that many or more") is the ceiling too, and no overflow
	f := newFakes()
	f.hung = 255
	tr := f.tracker()
	tr.Refresh()
	f.now = f.now.Add(15*time.Minute - time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("255 hung before: ready before 15 min")
	}
	f.now = f.now.Add(time.Second)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("255 hung before: not ready at 15 min")
	}
}

// The count is read from the FIRST answer only: the hold is over after its time even though the
// service goes on saying the same count, and the encoder check is not run while it holds.
func TestTheHungHoldIsSetOnceAndFollowsTheCaptureRules(t *testing.T) {
	f := newFakes()
	f.hung = 3
	tr := f.tracker()
	told := make(chan struct{}, 4)
	tr.Proved = func() { told <- struct{}{} }
	tr.Refresh()
	if f.encN != 0 {
		t.Fatal("the encoder check ran while the hold stood")
	}
	f.now = f.now.Add(2 * time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("not on trial after 2 min: %q", tr.Why())
	}
	f.now = f.now.Add(time.Hour)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("held again by a count already read: %q", tr.Why())
	}
	// on trial: a capture FAILURE in this worker doubles from where the hung count left it
	tr.CaptureFailed("source: x")
	f.now = f.now.Add(4*time.Minute - time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("ready before 4 min: the failure did not double the hold the hung count set")
	}
	f.now = f.now.Add(time.Second)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not on trial after 4 min")
	}
	// a session that sent frames ends it, and the service is told
	tr.SessionProved()
	select {
	case <-told:
	case <-time.After(2 * time.Second):
		t.Fatal("the service was not told that a session proved")
	}
	tr.CaptureFailed("source: x")
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("after a proved session the next failure is 1 min again")
	}
}

// A service that cannot answer yet: the count is taken from the first answer that comes.
func TestTheHungCountWaitsForTheFirstAnswer(t *testing.T) {
	f := newFakes()
	f.hung = 2
	f.svcErr = errNoCheck
	tr := f.tracker()
	tr.Refresh()
	f.svcErr = nil
	f.now = f.now.Add(5 * time.Second)
	tr.Refresh()
	if tr.Word().Ready || !strings.HasPrefix(tr.Why(), "capture: ") {
		t.Fatalf("%+v %q", tr.Word(), tr.Why())
	}
}
