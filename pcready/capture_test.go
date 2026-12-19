// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// A PC whose CAPTURE is broken (a headless server, no display output) must
// not say ready again a minute after every failed session because the encoder check, which
// encodes a synthetic picture, passed. Each failed session is followed by the next one the moment
// `ready` is said again (the worst case: the server offers it at once).
func TestACaptureFailureIsNotClearedByAPassingEncoderCheck(t *testing.T) {
	f := newFakes() // the encoder check passes every time it is asked
	tr := f.tracker()
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not ready before the first session")
	}
	changed(tr)
	var waits []time.Duration
	for len(waits) < 7 {
		failedAt := f.now
		tr.CaptureFailed("source: desktop duplication: no output")
		if w := tr.Word(); w.Ready || !strings.HasPrefix(tr.Why(), "capture: ") {
			t.Fatalf("after a failed capture: %+v %q", w, tr.Why())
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
	want := []time.Duration{1, 2, 4, 8, 15, 15, 15}
	for i, w := range want {
		if waits[i] != w*time.Minute {
			t.Fatalf("ready was said again %v after the failed sessions, want 1, 2, 4, 8, 15, 15, 15 min", waits)
		}
	}
	if f.encN != 1 {
		t.Fatalf("the encoder check was asked %d times: a capture failure is not the encoder's", f.encN)
	}
}

// A failed ENCODER check, or a passing one, during the capture wait changes nothing of it; only
// a session that sent frames ends the doubling.
func TestOnlyAProvedSessionEndsTheCaptureBackoff(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	tr.CaptureFailed("source: x") // 1 min
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not on trial after the first wait")
	}
	tr.SessionFailed("encoder: y") // an encoder failure in between, then the check passes again
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("the encoder check passed: %q", tr.Why())
	}
	tr.CaptureFailed("source: x") // the second capture failure: 2 min, the passing check reset nothing
	f.now = f.now.Add(119 * time.Second)
	tr.Refresh()
	if tr.Word().Ready {
		t.Fatal("ready before the doubled capture wait was over")
	}
	f.now = f.now.Add(time.Second)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatal("not on trial after 2 min")
	}
	tr.SessionProved()
	tr.CaptureFailed("source: x") // proved in between: 1 min again
	f.now = f.now.Add(time.Minute)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("a proved session did not end the doubling: %q", tr.Why())
	}
}

// A capture failure that arrives while a pass runs is not overwritten by that pass.
func TestACaptureFailureDuringAPassIsNotOverwritten(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	tr.Refresh()
	tr.c.Console = func() error { tr.CaptureFailed("source: gone"); return nil }
	f.now = f.now.Add(5 * time.Second)
	tr.Refresh()
	if w := tr.Word(); w.Ready || !strings.HasPrefix(tr.Why(), "capture: ") {
		t.Fatalf("%+v %q", w, tr.Why())
	}
	var none *Tracker
	none.CaptureFailed("x")
}

// An encoder check that never returns. The word is the unknown word once it
// is stale (as before), and the reason and the log say the check STARTED, not "not asked yet".
func TestAHungEncoderCheckSaysItStarted(t *testing.T) {
	f := newFakes()
	tr := f.tracker()
	hang, entered := make(chan struct{}), make(chan struct{})
	defer close(hang)
	tr.c.Encoder = func() error { close(entered); <-hang; return nil }
	var mu sync.Mutex
	var lines []string
	tr.Logf = func(s string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(s, a...)); mu.Unlock() }
	go tr.Refresh()
	<-entered
	if why := tr.Why(); !strings.Contains(why, "started") || strings.Contains(why, "not asked") {
		t.Fatalf("why says %q while the check hangs", why)
	}
	mu.Lock()
	said := strings.Contains(strings.Join(lines, "\n"), "the encoder check started")
	mu.Unlock()
	if !said {
		t.Fatal("no log line says the encoder check started")
	}
	if w := tr.Word(); w != notKnown {
		t.Fatalf("%+v", w)
	}
}
