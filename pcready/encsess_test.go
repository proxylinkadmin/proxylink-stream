// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"errors"
	"testing"
	"time"
)

// A PC whose encoder fails only in a SESSION (the real picture at the
// screen's own size; the check encodes a synthetic 720p one) must not be ready again 1 min after
// every failed session because the check passed and set the backoff to zero. Each failed session
// is followed by the next the moment ready is said again.
func TestASessionsEncoderFailureIsNotResetByAPassingCheck(t *testing.T) {
	f := newFakes() // the check passes every time
	tr := f.tracker()
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not ready before the first session")
	}
	var waits []time.Duration
	for len(waits) < 7 {
		failedAt := f.now
		tr.SessionFailed("encoder: no frame at 5120x1440")
		if tr.Word().Ready {
			t.Fatal("ready right after a session's encoder error")
		}
		for !tr.Word().Ready {
			f.now = f.now.Add(5 * time.Second)
			tr.Refresh()
			if f.now.Sub(failedAt) > time.Hour {
				t.Fatal("never ready again")
			}
		}
		waits = append(waits, f.now.Sub(failedAt))
	}
	for i, w := range []time.Duration{1, 2, 4, 8, 15, 15, 15} {
		if waits[i] != w*time.Minute {
			t.Fatalf("ready was said again %v after the failed sessions, want 1, 2, 4, 8, 15, 15, 15 min", waits)
		}
	}
	if f.encN != 8 { // once at the start, once after each wait: never a loop of checks
		t.Fatalf("the encoder check ran %d times", f.encN)
	}
	// only a session that sent frames ends the doubling
	tr.SessionProved()
	tr.SessionFailed("encoder: x")
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("after a proved session the next failure waits 1 min again: %q", tr.Why())
	}
}

// A check that failed before any session keeps today's behaviour: it tests exactly what failed,
// so its pass clears its own backoff.
func TestACheckThatFailedBeforeAnySessionIsClearedByItsPass(t *testing.T) {
	f := newFakes()
	f.encErr = errors.New("no hardware encoder")
	tr := f.tracker()
	tr.Refresh() // fails: 1 min
	f.now = f.now.Add(time.Minute)
	tr.Refresh() // fails: 2 min
	f.encErr = nil
	f.now = f.now.Add(2 * time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("the check passed: %q", tr.Why())
	}
	// the backoff is back at its start: a session failure now waits 1 min, not 4
	tr.SessionFailed("encoder: x")
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("a passing check before any session did not reset its own backoff: %q", tr.Why())
	}
}
