// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"strings"
	"testing"
	"time"
)

// A session that SENT frames and then lost its source (a lock, a UAC
// prompt, a mode change the source does not absorb) must not walk a healthy PC to 15 min of "not
// ready". Before, it was filed as a capture failure and doubled every time.
func TestASourceLostAfterFramesHoldsReadyOffAndNeverDoubles(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	changed(tr)
	for i := 0; i < 8; i++ {
		lostAt := f.now
		tr.CaptureLost("source: access lost", 900, 30*time.Second)
		if w := tr.Word(); w.Ready || !strings.HasPrefix(tr.Why(), "capture: a session lost its source after it had sent frames") {
			t.Fatalf("after a lost source: %+v %q", w, tr.Why())
		}
		if i == 0 && !changed(tr) {
			t.Fatal("the retraction was not poked: it must go out at once")
		}
		f.now = f.now.Add(time.Minute - time.Second)
		tr.Refresh()
		if tr.Word().Ready {
			t.Fatalf("lost source %d: ready before the hold of 1 min was over", i+1)
		}
		f.now = f.now.Add(time.Second)
		tr.Refresh()
		if !tr.Word().Ready {
			t.Fatalf("lost source %d: not ready %s after it (%q): the hold doubled", i+1, f.now.Sub(lostAt), tr.Why())
		}
	}
	if f.encN != 1 {
		t.Fatalf("the encoder check ran %d times", f.encN)
	}
}

// It neither doubles nor CLEARS the wait a real capture failure stands at: the session did not
// end clean. On trial after a 2 min hold, a lost source holds 2 min (not 1, not 4), and the next
// capture failure is 4 min.
func TestALostSourceLeavesTheCaptureBackoffAsItIs(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	tr.CaptureFailed("source: x") // 1 min
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	tr.CaptureFailed("source: x") // 2 min
	f.now = f.now.Add(2 * time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not on trial")
	}
	tr.CaptureLost("source: y", 10, time.Second)
	f.now = f.now.Add(2*time.Minute - time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("a lost source on trial was held under the standing 2 min")
	}
	f.now = f.now.Add(time.Second)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("a lost source doubled the wait: %q", tr.Why())
	}
	tr.CaptureFailed("source: x") // 4 min: the lost source cleared nothing
	f.now = f.now.Add(4*time.Minute - time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("the lost source cleared the doubling")
	}
	// a proved session ends a lost-source hold too
	tr.CaptureLost("source: y", 10, time.Second)
	tr.SessionProved()
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("a proved session did not end the hold: %q", tr.Why())
	}
	var none *Tracker
	none.CaptureLost("x", 1, 0)
}
