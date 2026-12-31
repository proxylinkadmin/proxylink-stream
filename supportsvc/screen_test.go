// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Maria sits at the PC, session 1, and said yes.
func atThePC() *fakeHost {
	h := newHost()
	h.signedIn = map[uint32]fakeSignIn{1: {'m', true}}
	return h
}

// has: the screen of the PC is of session sid, where that one is signed in.
func (r *run) has(sid uint32, who byte) {
	r.set(func(h *fakeHost) { h.console, h.signedIn[sid] = sid, fakeSignIn{who, true} })
}

// goesOn: the old worker is gone at the next look, and a new one is there soon after. It returns what that one is told.
func (r *run) goesOn(old *fakeWorker) (*fakeWorker, svcpipe.SupportIdentity) {
	r.t.Helper()
	if code, ended := r.look(); ended {
		r.t.Fatalf("ended with %d\n%s", code, r.h.log())
	}
	if !old.dead() {
		r.t.Fatal("the old picture goes on")
	}
	n := r.h.started()
	if code, after, ended := r.pass(3 * time.Second); ended {
		r.t.Fatalf("ended with %d after %s\n%s", code, after, r.h.log())
	}
	if r.h.started() != n+1 {
		r.t.Fatalf("%d new workers\n%s", r.h.started()-n, r.h.log())
	}
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	return w, w.srv.Support.Identity
}

// The whole way round: Maria, "Switch user", Nikos signs in, the screen is Maria's again.
func TestTheSessionGoesOnWithWhoeverHasTheScreen(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	w := r.worker()
	if id := w.srv.Support.Identity; id.Pin != svcpipe.PinPerson || id.Session != 1 || id.SignIn != [32]byte{'m'} || id.Person != 1 {
		t.Fatalf("Maria's worker: %v %d %d", id.Pin, id.Session, id.Person)
	}
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	seed := w.srv.Support.Identity.Seed

	r.has(2, nobody)
	w, id := r.goesOn(w)
	if id.Pin != svcpipe.PinNobody || id.Session != 2 || id.SignIn != [32]byte{} || id.Person != 0 || id.Seed != seed {
		t.Fatalf("the sign-in screen: %v %d %d", id.Pin, id.Session, id.Person)
	}
	r.has(2, 'n') // the sign-in screen's session is Nikos's now: the number is the same
	w, id = r.goesOn(w)
	if id.Pin != svcpipe.PinPerson || id.Session != 2 || id.SignIn != [32]byte{'n'} || id.Person != 2 {
		t.Fatalf("Nikos: %v %d %d", id.Pin, id.Session, id.Person)
	}
	if _, _, ended := r.pass(10 * time.Minute); ended {
		t.Fatal("it ended")
	}
	r.has(1, 'm')
	w, id = r.goesOn(w)
	if id.Session != 1 || id.Person != 1 {
		t.Fatalf("Maria again: %d %d", id.Session, id.Person)
	}
	r.has(1, 'M') // she signed out and in again: the same session number, another sign-in
	_, id = r.goesOn(w)
	if id.Person != 3 {
		t.Fatalf("a new sign-in of the same name is number %d", id.Person)
	}
	if want := []string{"session 1, pin 3", "session 2, pin 4", "session 2, pin 3", "session 1, pin 3", "session 1, pin 3"}; !reflect.DeepEqual(h.bars, want) {
		t.Errorf("whose notice: %q", h.bars)
	}
	r.h.person() // End session, whoever presses it
	r.ends(ExitPersonEnd)
}

// Not known is not "nobody": no picture, no input, and the session waits.
func TestNoPictureWhileWindowsDoesNotSayWhoIsThere(t *testing.T) {
	for name, away := range map[string]func(h *fakeHost){
		"no session has the console": func(h *fakeHost) { h.console = NoSession },
		"no name for it":             func(h *fakeHost) { h.console = 2 },
		"the services' session":      func(h *fakeHost) { h.console, h.signedIn[0] = 0, fakeSignIn{nobody, true} },
	} {
		t.Run(name, func(t *testing.T) {
			h := atThePC()
			r := start(t, h)
			w := r.worker()
			w.say(svcpipe.LinkUp | svcpipe.LinkReady)
			r.look()
			r.set(away)
			if err := w.srv.P.CtrlAltDel(); err == nil {
				t.Error("Ctrl+Alt+Del is sent")
			}
			r.look()
			if !w.dead() {
				t.Fatal("the picture goes on")
			}
			if code, _, ended := r.pass(4 * time.Minute); ended || h.started() != 1 {
				t.Fatalf("ended %v with %d, %d workers", ended, code, h.started())
			}
			// nobody can end it from outside meanwhile: so it does not last
			if code, _, ended := r.pass(2 * time.Minute); !ended || code != ExitNoIngest {
				t.Fatalf("ended %v with %d", ended, code)
			}
		})
	}
}

// Files and the clipboard are the first person's: shut for everybody else, open again when the same Windows account signs
// in again, whichever number its session has. A session with either goes on meanwhile.
func TestFilesAndClipboardStayWithTheFirstPerson(t *testing.T) {
	h := atThePC()
	theirs := &askedFiles{}
	h.files = theirs
	h.config = strings.Replace(strings.Replace(h.config, `"files":false`, `"files":true`, 1), `"clipboard":false`, `"clipboard":true`, 1)
	r := start(t, h)
	w := r.worker()
	open := func(w *fakeWorker) (clip, files bool) {
		t.Helper()
		f := personOnly{theirs, w.srv.P.(pinned).s.personInFront}
		who, err := f.Person()
		_, _, _, err2 := f.StartHelper()
		_, _, _, err3 := f.StartActor("S-1")
		if _, _, _, err4 := f.StartActorFull("S-1"); (err == nil) != (err4 == nil) {
			t.Fatalf("the full rights are open to somebody else: %v %v", err, err4)
		}
		if (err == nil) != (who != "") || (err == nil) != (err2 == nil) || (err == nil) != (err3 == nil) {
			t.Fatalf("files are half open: %q %v %v %v", who, err, err2, err3)
		}
		if err != nil && !errors.Is(err, xfer.ErrNoUser) {
			t.Fatal(err)
		}
		return w.srv.Support.Unlocked(), err == nil
	}
	if clip, files := open(w); !clip || !files {
		t.Fatalf("Maria: clipboard %v files %v", clip, files)
	}
	for i, next := range []struct {
		sid  uint32
		who  byte
		same bool
	}{{2, nobody, false}, {2, 'n', false}, {1, 'm', true}, {1, 'M', true}, {2, 'n', false}, {3, 'M', true}, {3, nobody, false}, {3, 'n', false}} {
		r.has(next.sid, next.who)
		if clip, files := open(w); clip != next.same || files != next.same {
			t.Fatalf("%d %v: at once: clipboard %v files %v", i, next, clip, files)
		}
		if _, _, _, err := w.srv.P.StartHelper(); !errors.Is(err, svcpipe.ErrNoUser) {
			t.Fatalf("%d %v: a clipboard helper for the picture of before: %v", i, next, err)
		}
		w, _ = r.goesOn(w)
		if clip, files := open(w); clip != next.same || files != next.same {
			t.Fatalf("%d %v: clipboard %v files %v", i, next, clip, files)
		}
		if next.same && theirs.at != next.sid {
			t.Fatalf("%d %v: the files are asked of session %d", i, next, theirs.at)
		}
		if _, _, _, err := w.srv.P.StartHelper(); errors.Is(err, svcpipe.ErrNoUser) == next.same {
			t.Fatalf("%d %v: a clipboard helper: %v", i, next, err)
		}
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// Windows did not name the account at the start: only the first sign-in itself is that person.
func TestAnUnnamedAccountIsNobodyAgain(t *testing.T) {
	h := atThePC()
	h.noAccount = true
	h.files = &askedFiles{}
	h.config = strings.Replace(h.config, `"files":false`, `"files":true`, 1)
	r := start(t, h)
	w := r.worker()
	if _, ok := w.srv.P.(pinned).s.personInFront(); !ok {
		t.Fatal("the first sign-in is shut")
	}
	r.set(func(h *fakeHost) { h.noAccount = false })
	r.has(1, 'M')
	r.goesOn(w)
	if _, ok := w.srv.P.(pinned).s.personInFront(); ok {
		t.Fatal("open for an account nobody compared")
	}
	close(r.stop)
	r.ends(ExitStopped)
}

type askedFiles struct{ at uint32 }

func (f *askedFiles) At(sid uint32)         { f.at = sid }
func (*askedFiles) Person() (string, error) { return "S-1", nil }
func (*askedFiles) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, nil
}
func (*askedFiles) StartActor(string) (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, nil
}
func (*askedFiles) StartActorFull(string) (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, nil
}
func (*askedFiles) Close(time.Duration) bool { return true }

// Ctrl+Alt+Del goes to the screen that this worker shows, and to no other.
func TestCtrlAltDelFollowsTheScreen(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	w := r.worker()
	old := w.srv.P
	r.has(2, 'n')
	if old.CtrlAltDel() == nil {
		t.Error("the old worker's goes to the next person")
	}
	w, _ = r.goesOn(w)
	if err := w.srv.P.CtrlAltDel(); err != nil {
		t.Error(err)
	}
	if old.CtrlAltDel() == nil || h.sas != 1 {
		t.Errorf("sent %d times", h.sas)
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// What was held is let go of in the session where it was pressed: at once on the sign-in screen that became a person's,
// and for a person who went away when they are back, or at the end.
func TestHeldKeysStayWithTheirSession(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	w := r.worker()
	r.has(2, nobody)
	w, _ = r.goesOn(w)
	if got := h.letGoCalls(); got != "" {
		t.Fatalf("on the sign-in screen: %q", got)
	}
	r.has(2, 'n')
	w, _ = r.goesOn(w)
	if got := h.letGoCalls(); got != "session 2, 0 workers running" {
		t.Fatalf("of the sign-in screen: %q", got)
	}
	r.has(1, 'm')
	r.goesOn(w)
	if got := h.letGoCalls(); got != "session 2, 0 workers running; "+once {
		t.Fatalf("Maria is back: %q", got)
	}
	close(r.stop)
	r.ends(ExitStopped)
	// Nikos is still signed in behind her, and nobody looks after his keys any more
	if got := h.letGoCalls(); got != "session 2, 0 workers running; "+once+"; session 2, 0 workers running" {
		t.Fatalf("at the end: %q", got)
	}
}

// signsOut: the tool's note, its end, and Windows' sign-in screen.
func (r *run) signsOut(note bool) {
	r.set(func(h *fakeHost) { h.signedOut = note })
	close(r.h.parentDone)
}

// The first person signs out: the session goes on without the tool, for the technician who signs in as an administrator.
func TestItGoesOnWithoutTheTool(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.signsOut(true)
	if code, _, ended := r.pass(4 * time.Second); ended || !w.dead() || h.started() != 1 { // it says its end before Windows ends it
		t.Fatalf("ended with %d, %d workers\n%s", code, h.started(), h.log())
	}
	if code, _, ended := r.pass(16 * time.Second); ended || h.started() != 2 { // Windows takes its time: another program asks something
		t.Fatalf("ended with %d, %d workers\n%s", code, h.started(), h.log())
	}
	w = r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.has(1, nobody)
	w, id := r.goesOn(w)
	if id.Pin != svcpipe.PinNobody {
		t.Fatal(id.Pin)
	}
	if !strings.Contains(h.log(), "the session goes on, and this service ends it") {
		t.Fatal(h.log())
	}
	r.has(1, 'a')
	r.goesOn(w)
	if _, _, ended := r.pass(10 * time.Minute); ended {
		t.Fatal("it ended")
	}
	r.h.person()
	r.ends(ExitPersonEnd)
	if h.left == nil || len(h.left.there()) != 0 {
		t.Fatal("it did not tidy up")
	}
}

// Without both, the tool's word and Windows', it ends as it always did.
func TestATrueSignOutAndNothingElse(t *testing.T) {
	h := atThePC() // killed: no note, though Windows says that she is gone too
	r := start(t, h)
	r.worker()
	r.set(func(h *fakeHost) { h.signedIn[1] = fakeSignIn{nobody, true} })
	r.signsOut(false)
	r.ends(ExitToolGone)

	for name, windows := range map[string]func(h *fakeHost){
		"she is still signed in": func(h *fakeHost) {},
		"Windows does not say":   func(h *fakeHost) { h.goneUnknown = true },
	} {
		h := atThePC()
		r := start(t, h)
		r.worker().say(svcpipe.LinkUp | svcpipe.LinkReady)
		r.set(windows)
		r.signsOut(true)
		code, after, ended := r.pass(5 * time.Minute)
		if !ended || code != ExitToolGone || after < SignOutLimit-2*time.Second || after > SignOutLimit+2*time.Second {
			t.Errorf("%s: ended %v with %d after %s", name, ended, code, after)
		}
	}

	h = remoteHost() // inside Remote Desktop a sign-out ends it
	r = start(t, h)
	r.worker()
	r.signsOut(true)
	r.ends(ExitToolGone)
}

// Every end without a tool: the service says to our server why, and removes everything.
func TestEveryEndWithoutTheTool(t *testing.T) {
	alone := func(t *testing.T) (*run, *fakeWorker) {
		h := atThePC()
		r := start(t, h)
		w := r.worker()
		w.say(svcpipe.LinkUp | svcpipe.LinkReady)
		r.signsOut(true)
		r.has(1, nobody)
		w, _ = r.goesOn(w)
		return r, w
	}
	for _, c := range []struct {
		name string
		want uint32
		do   func(r *run, w *fakeWorker)
	}{
		{"End session", ExitPersonEnd, func(r *run, w *fakeWorker) { r.h.person() }},
		{"our server says over", ExitStopped, func(r *run, w *fakeWorker) { w.say(svcpipe.LinkUp | svcpipe.LinkOver) }},
		{"a grant was refused", ExitRefused, func(r *run, w *fakeWorker) { w.srv.Support.Refused("the wrong label") }},
		{"the time is up", ExitExpired, func(r *run, w *fakeWorker) {
			r.set(func(h *fakeHost) { h.mono += time.Hour; h.wall = h.wall.Add(time.Hour) })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, w := alone(t)
			c.do(r, w)
			r.ends(c.want)
			if !w.dead() || r.h.left == nil || len(r.h.left.there()) != 0 {
				t.Fatal("something is left")
			}
		})
	}
	// while the tool lives it is the one that hears our server
	h := atThePC()
	r := start(t, h)
	r.worker().say(svcpipe.LinkUp | svcpipe.LinkReady | svcpipe.LinkOver)
	if _, _, ended := r.pass(10 * time.Second); ended {
		t.Fatal("the service ended beside its tool")
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// The loop does not spin on a tool that is gone.
func TestTheLoopRestsWithoutTheTool(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	w := r.worker()
	r.signsOut(true)
	r.has(1, nobody)
	r.goesOn(w)
	looks := func() int { h.mu.Lock(); defer h.mu.Unlock(); return h.asked }
	was := looks()
	time.Sleep(500 * time.Millisecond)
	if n := looks() - was; n > 40 {
		t.Fatalf("Windows was asked %d times in half a second", n)
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// The worker's own look: what it may show, asked around every picture.
func TestWhatAWorkerMayShow(t *testing.T) {
	console, person, nobodyThere := uint32(1), true, true
	now := time.Unix(100, 0)
	of := func(pin svcpipe.Pin) func() bool {
		return shownOf(svcpipe.SupportIdentity{Session: 1, Pin: pin}, func() uint32 { return console }, func() time.Time { return now },
			func(uint32) bool { return person }, func(uint32) bool { return person }, func(uint32) bool { return nobodyThere })
	}
	remote, at, signIn, plain := of(svcpipe.PinRemote), of(svcpipe.PinPerson), of(svcpipe.PinNobody), of(svcpipe.PinConsole)
	if !remote() || !at() || !signIn() || !plain() {
		t.Fatal("nothing is shown")
	}
	nobodyThere = false // somebody signed in: the very next picture is not shown, without any time in between
	if signIn() {
		t.Error("the sign-in screen's worker shows a person")
	}
	person = false
	now = now.Add(shownFor)
	if at() || remote() || !plain() {
		t.Error("another sign-in is shown")
	}
	console, person, nobodyThere, now = 2, true, true, now.Add(shownFor)
	if at() || signIn() || plain() || !remote() {
		t.Error("another session is shown")
	}
}

func TestTheFirstScreen(t *testing.T) {
	for name, c := range map[string]struct {
		console uint32
		at      map[uint32]fakeSignIn
		want    svcpipe.Pin
	}{
		"at the PC":                              {1, map[uint32]fakeSignIn{1: {'m', true}}, svcpipe.PinPerson},
		"in Remote Desktop":                      {2, map[uint32]fakeSignIn{1: {'m', true}, 2: {'n', true}}, svcpipe.PinRemote},
		"Windows does not say":                   {1, nil, svcpipe.PinConsole},
		"not in front, and not the console":      {2, map[uint32]fakeSignIn{1: {'m', false}}, svcpipe.PinConsole},
		"nobody signed in where the tool runs?!": {1, map[uint32]fakeSignIn{1: {nobody, true}}, svcpipe.PinConsole},
	} {
		h := newHost()
		h.console, h.signedIn = c.console, c.at
		got := firstScreen(h, 1, true)
		if got.pin != c.want || got.session != 1 || (got.who != capture.SignIn{}) != (c.want == svcpipe.PinPerson || c.want == svcpipe.PinRemote) {
			t.Errorf("%s: %+v", name, fmt.Sprint(got.pin, got.session))
		}
	}
}

// Windows ends the worker of a sign-in that is signed out before it says that the screen changed hands. That is no quick end: the
// next worker would not be ready for our server for a minute.
func TestAWorkerThatEndedWithItsSignInIsNoQuickEnd(t *testing.T) {
	h := atThePC()
	r := start(t, h)
	r.worker().say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.crash()
	r.look() // the end is seen before the change
	r.has(1, nobody)
	if code, _, ended := r.pass(3 * time.Second); ended {
		t.Fatal(code)
	}
	next := r.worker()
	if h.started() != 2 || next.srv.Support.Identity.Pin != svcpipe.PinNobody {
		t.Fatalf("no new worker at the sign-in screen\n%s", h.log())
	}
	if quick, _, _ := next.srv.Health(); quick != 0 {
		t.Fatalf("it is told of %d quick ends", quick)
	}
	r.crash() // on the same screen it is one
	if code, _, ended := r.pass(5 * time.Second); ended {
		t.Fatal(code)
	}
	if quick, _, _ := r.worker().srv.Health(); quick != 1 {
		t.Fatalf("the next one is told of %d quick ends", quick)
	}
}

// The person said yes in Remote Desktop, to a box that does not say that the session goes on, and sits at the PC now: only
// their own screen is shown, and it ends when somebody else gets it. The other way round Remote Desktop stays what it is.
func TestItFollowsOnlyWhenTheBoxSaidSo(t *testing.T) {
	h := atThePC()
	h.config = strings.Replace(h.config, `"goes_on":true`, `"goes_on":false`, 1)
	r := start(t, h)
	if id := r.worker().srv.Support.Identity; id.Pin != svcpipe.PinConsole || id.Person != 0 {
		t.Fatalf("%+v", id)
	}
	r.has(2, 'x')
	if code, after, ended := r.pass(time.Minute); !ended || code != ExitSessionMoved || h.started() != 1 {
		t.Fatalf("ended %v with %d after %s, %d workers", ended, code, after, h.started())
	}

	h = remoteHost()
	if !strings.Contains(h.config, `"goes_on":true`) {
		t.Fatal("this shows nothing")
	}
	if got := firstScreen(h, 1, true); got.pin != svcpipe.PinRemote {
		t.Fatal(got.pin)
	}
}

// Whose screen it is, is said only when Windows named them.
func TestAPersonWindowsDidNotNameIsNotCalledTheFirst(t *testing.T) {
	h := newHost()
	r := start(t, h)
	if id := r.worker().srv.Support.Identity; id.Pin != svcpipe.PinConsole || id.Person != 0 {
		t.Fatalf("%+v", id)
	}
	r = start(t, atThePC())
	if id := r.worker().srv.Support.Identity; id.Person != 1 {
		t.Fatalf("%+v", id)
	}
}

// Most tests have no Windows that names anybody, and none of them is about waiting for it.
func init() { namesWait = 0 }

// Windows does not say at once who is signed in: it is asked again, and the session follows the screen as the box said.
func TestWindowsIsAskedAgainWhoIsSignedIn(t *testing.T) {
	namesWait = 5 * time.Second
	defer func() { namesWait = 0 }()
	h := newHost()
	time.AfterFunc(600*time.Millisecond, func() {
		h.mu.Lock()
		h.signedIn = atThePC().signedIn
		h.mu.Unlock()
	})
	r := start(t, h)
	for i := 0; h.started() == 0; i++ {
		if i > 400 {
			t.Fatal("no worker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if id := r.worker().srv.Support.Identity; id.Pin != svcpipe.PinPerson || id.Person != 1 {
		t.Fatalf("%+v", id)
	}
}
