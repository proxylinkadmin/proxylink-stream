// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

// A worker that ended without letting go of what the technician held: a crash, a kill, a hang. Seen on a
// PC: Ctrl and the left button stayed down, also after the session had ended.

import (
	"strings"
	"testing"
	"time"
)

func (h *fakeHost) letGoCalls() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.letGos, "; ")
}

const once = "session 1, 0 workers running"

// crash: the worker is gone, and nobody asked it to go.
func (r *run) crash() {
	w := r.worker()
	r.h.mu.Lock()
	w.killed = true
	r.h.mu.Unlock()
	close(w.gone)
	w.done <- 1
}

func TestAWorkerThatDiesIsLetGoFor(t *testing.T) {
	h := newHost()
	r := start(t, h)
	r.crash()
	r.look()
	if got := h.letGoCalls(); got != once {
		t.Fatalf("%q", got)
	}
	r.pass(10 * time.Second)
	if h.started() != 2 || h.letGoCalls() != once {
		t.Fatalf("%d workers, %q", h.started(), h.letGoCalls())
	}
	if !strings.Contains(h.log(), "gone with 2 keys or buttons down") {
		t.Fatal(h.log())
	}
}

// The third in a row ends the session: what that one held is let go of too.
func TestTheLastWorkerThatDiesIsLetGoFor(t *testing.T) {
	h := newHost()
	r := start(t, h)
	for i := 1; i <= 3; i++ {
		r.crash()
		if i < 3 {
			r.pass(10 * time.Second)
		}
	}
	r.ends(ExitCrash)
	if got := h.letGoCalls(); got != once+"; "+once+"; "+once {
		t.Fatalf("%q", got)
	}
}

// Another Windows session has the console: nothing is sent to Windows until it is back.
func TestItIsLetGoWhenTheConsoleIsBack(t *testing.T) {
	h := newHost()
	r := start(t, h)
	w := r.worker()
	r.h.mu.Lock()
	w.killed, h.console = true, 2
	r.h.mu.Unlock()
	close(w.gone)
	w.done <- 1
	r.pass(5 * time.Second)
	if got := h.letGoCalls(); got != "" {
		t.Fatalf("while another session has the console: %q", got)
	}
	r.set(func(h *fakeHost) { h.console = 1 })
	r.pass(10 * time.Second)
	if h.letGoCalls() != once || h.started() != 2 {
		t.Fatalf("%q, %d workers", h.letGoCalls(), h.started())
	}
}

// A worker that hangs is ended by force, and is gone before anything is let go of: or it could press again.
func TestAWorkerThatHangsIsLetGoForAfterItIsGone(t *testing.T) {
	k := newHeldKeys()
	k.hang = make(chan struct{})
	r := newTogether(t, k, nil)
	r.holding(k)
	r.h.person()
	r.end(ExitPersonEnd)
	close(k.hang)
	if got := r.h.letGoCalls(); got != once {
		t.Fatalf("%q", got)
	}
}

// A worker that let go by itself owes nothing: a key that is down then is the person's own.
func TestAHealthyEndLetsGoOfNothingElse(t *testing.T) {
	k := newHeldKeys()
	r := newTogether(t, k, nil)
	r.holding(k)
	r.h.person()
	r.end(ExitPersonEnd)
	if got := r.h.letGoCalls(); got != "" {
		t.Fatalf("%q", got)
	}
}

// Inside Remote Desktop the keys belong to that session: they are let go of there, though somebody else has the
// console, and only while it is still that person's.
func TestAWorkerThatDiesInsideRemoteDesktopIsLetGoFor(t *testing.T) {
	h := remoteHost()
	r := start(t, h)
	r.crash()
	r.look()
	if got := h.letGoCalls(); got != once {
		t.Fatalf("%q", got)
	}
	h = remoteHost()
	r = start(t, h)
	r.worker() // it is Maria's from here on
	r.set(func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'x', true} })
	r.crash()
	r.look()
	if got := h.letGoCalls(); got != "" {
		t.Fatalf("something was done in another person's session: %q\n%s", got, h.log())
	}
}

// Windows is slow while the screen changes hands, and the let-go that ran out of time is done again.
func TestALetGoThatFailsIsDoneAgain(t *testing.T) {
	h := newHost()
	h.letGoFails = 1
	r := start(t, h)
	r.crash()
	r.pass(10 * time.Second)
	if h.started() != 2 || h.letGoCalls() != once+"; "+once {
		t.Fatalf("%d workers, %q", h.started(), h.letGoCalls())
	}

	h = newHost() // it never works: the next worker is not held up for ever
	h.letGoFails = 99
	r = start(t, h)
	r.crash()
	r.pass(10 * time.Second)
	if n := strings.Count(h.letGoCalls(), once); h.started() != 2 || n < 2 || n > letGoTries {
		t.Fatalf("%d workers, %q", h.started(), h.letGoCalls())
	}

	k := newHeldKeys() // at the end there is no next worker: all tries at once
	k.hang = make(chan struct{})
	g := newTogether(t, k, nil)
	g.holding(k)
	g.h.mu.Lock()
	g.h.letGoFails = 1
	g.h.mu.Unlock()
	g.h.person()
	g.end(ExitPersonEnd)
	close(k.hang)
	if got := g.h.letGoCalls(); got != once+"; "+once {
		t.Fatalf("%q", got)
	}
}
