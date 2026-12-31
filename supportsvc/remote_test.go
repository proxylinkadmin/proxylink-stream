// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// The tool was started inside Remote Desktop: session 1 is Maria's, and Nikos sits at the PC, session 2.
func remoteHost() *fakeHost {
	h := newHost()
	h.console = 2
	h.signedIn = map[uint32]fakeSignIn{1: {'m', true}, 2: {'n', true}}
	return h
}

func TestARemoteDesktopSessionIsShownAndNoOther(t *testing.T) {
	h := remoteHost()
	r := start(t, h)
	w := r.worker()
	id := w.srv.Support.Identity
	if id.Session != 1 || id.SignIn != [32]byte{'m'} {
		t.Fatalf("the worker is told session %d, sign-in %v", id.Session, id.SignIn[0])
	}
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	if _, _, ended := r.pass(time.Minute); ended || h.started() != 1 || w.dead() {
		t.Fatal("it did not go on")
	}
	if !w.srv.Support.Unlocked() {
		t.Error("no clipboard in an active, unlocked session")
	}
	for _, did := range h.acts() {
		if strings.HasSuffix(did, " 2") {
			t.Errorf("something was done in the session at the console: %s", did)
		}
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// Windows sends Ctrl+Alt+Del to the console, and somebody else sits there.
func TestNoCtrlAltDelFromARemoteDesktopSession(t *testing.T) {
	h := remoteHost()
	r := start(t, h)
	p := r.worker().srv.P
	r.set(func(h *fakeHost) { h.console = 1 }) // not even then: it could be another one a moment later
	if err := p.CtrlAltDel(); err == nil || p.SASPolicy() != "none" {
		t.Error("Ctrl+Alt+Del is offered or sent")
	}
	h.mu.Lock()
	if h.sas != 0 {
		t.Error("it reached Windows")
	}
	h.mu.Unlock()
	close(r.stop)
	r.ends(ExitStopped)
}

// Every way that session can stop being in front of Maria: the picture stops at once, no worker starts anywhere, and
// after 30 s the support session ends. The console, which is there the whole time, is never taken instead.
func TestARemoteDesktopSessionThatGoesAway(t *testing.T) {
	for name, away := range map[string]func(h *fakeHost){
		"its window was closed":                     func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'m', false} },
		"she signed out":                            func(h *fakeHost) { delete(h.signedIn, 1) },
		"its number was given to another person":    func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'x', true} },
		"and that one has the console":              func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'x', true}; h.console = 1 },
		"Windows does not say":                      func(h *fakeHost) { h.signedIn = nil },
		"she goes on in another session of her own": func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'m', false}; h.signedIn[3] = fakeSignIn{'m', true} },
	} {
		t.Run(name, func(t *testing.T) {
			h := remoteHost()
			r := start(t, h)
			w := r.worker()
			w.say(svcpipe.LinkUp | svcpipe.LinkReady)
			r.look()
			r.set(away)
			if w.srv.Support.Unlocked() {
				t.Error("the clipboard goes on")
			}
			if _, _, _, err := w.srv.P.StartHelper(); !errors.Is(err, svcpipe.ErrNoUser) {
				t.Errorf("a helper: %v", err)
			}
			r.look()
			if !w.dead() {
				t.Fatal("the picture goes on")
			}
			code, after, ended := r.pass(time.Minute)
			if !ended || code != ExitSessionMoved || after < 28*time.Second || after > 31*time.Second || h.started() != 1 {
				t.Fatalf("code %d after %s, %d workers", code, after, h.started())
			}
		})
	}
}

func TestSheOpensHerRemoteDesktopAgain(t *testing.T) {
	h := remoteHost()
	r := start(t, h)
	w := r.worker()
	r.set(func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'m', false} })
	if _, _, ended := r.pass(20 * time.Second); ended || !w.dead() {
		t.Fatal("ended before 30 s, or the picture went on")
	}
	r.set(func(h *fakeHost) { h.signedIn[1] = fakeSignIn{'m', true} })
	if _, _, ended := r.pass(5 * time.Second); ended {
		t.Fatal("ended although she is back")
	}
	if w2 := r.worker(); w2 == w || h.started() != 2 {
		t.Fatal("no new picture")
	}
	close(r.stop)
	r.ends(ExitStopped)
}

func TestTheWorkerAsksForItselfAndNotTooOften(t *testing.T) {
	now, asked, yes := time.Unix(100, 0), 0, true
	here := remembered(shownFor, func() time.Time { return now }, func() bool { asked++; return yes })
	for i := 0; i < 5; i++ {
		if !here() {
			t.Fatal("no")
		}
	}
	yes = false
	now = now.Add(shownFor)
	if here() || asked != 2 {
		t.Fatalf("asked %d times", asked)
	}
	if shownFor > 100*time.Millisecond {
		t.Error("the picture must stop at once")
	}
	if (capture.SignIn{}).Shows(1) {
		t.Error("nobody shows")
	}
}
