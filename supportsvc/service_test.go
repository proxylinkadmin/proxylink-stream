// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

func init() { Version = testVersion }

// fakeHost is a Windows with a clock the test moves. Everything done to it is in did, in order.
type fakeHost struct {
	wide         bool // files_wide as Files was told
	mu           sync.Mutex
	did          []string
	wall         time.Time
	mono         time.Duration
	slept        time.Duration // of mono
	dozes        bool          // it sleeps right after it was asked
	power        chan struct{} // what Windows says of sleep
	config       string
	guard        string // guard.json; "": there is none
	guardFails   int    // so many reads of it fail first
	said         string // to Windows' debug output
	noConfig     bool   // config.json is not there yet
	parentErr    error  // Windows does not say
	facts        Facts
	factsErr     error // Windows says when the process began, and not its path
	pubErr       error
	startErr     error
	files        Files // what Windows has for files, when the config asks
	filesErr     error
	clipErr      error           // Windows does not say who is signed in
	piped        []*xfer.Service // what each worker's second pipe is served with; nil: it has none
	lock         string          // what Windows says of the pinned session's lock; "" = unlocked
	console      uint32
	signedIn     map[uint32]fakeSignIn // nil: Windows says nothing
	noAccount    bool                  // Windows names no account
	asked        int                   // how often SignIn was
	signedOut    bool                  // the tool's note
	goneUnknown  bool                  // Windows does not say whether a sign-in ended
	bars         []string              // for whom a notice could be shown
	parentDone   chan struct{}
	parentClosed bool
	pub          []byte
	workers      []*fakeWorker
	dies         time.Duration // how long a worker still runs after Kill; negative: for ever
	person, lost func()
	sas          int          // Ctrl+Alt+Del that reached Windows
	left         *fakeLeft    // what the tool left; nil: a test that does not look at it
	letGoFails   int          // how many more LetGo calls fail
	letGos       []string     // LetGo: how many workers were still running at each call
	logged       bytes.Buffer // read it with log()
}

// What Run and the workers' goroutines still write is read under the lock, and only here.
func (h *fakeHost) log() string { h.mu.Lock(); defer h.mu.Unlock(); return h.logged.String() }
func (h *fakeHost) acts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.did...)
}
func (h *fakeHost) pubBin() []byte { h.mu.Lock(); defer h.mu.Unlock(); return h.pub }
func (h *fakeHost) started() int   { h.mu.Lock(); defer h.mu.Unlock(); return len(h.workers) }
func (w *fakeWorker) dead() bool   { w.h.mu.Lock(); defer w.h.mu.Unlock(); return w.killed }

// fakePlatform: nothing else of it is called in these tests.
type fakePlatform struct {
	svcpipe.Platform
	h *fakeHost
}

func (p fakePlatform) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, errors.New("no helper here")
}
func (p fakePlatform) CtrlAltDel() error { p.h.mu.Lock(); p.h.sas++; p.h.mu.Unlock(); return nil }

type fakeWorker struct {
	srv    *svcpipe.Server
	done   chan uint32
	killed bool
	h      *fakeHost
	gone   chan struct{} // closed when it is gone, some time after Kill
}

func (w *fakeWorker) Done() <-chan uint32 { return w.done }
func (w *fakeWorker) Kill() {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	went := func() { w.done <- 0; close(w.gone) }
	if w.killed = true; w.h.dies == 0 {
		went()
	} else if w.h.dies > 0 {
		time.AfterFunc(w.h.dies, went)
	}
}

func (h *fakeHost) Gone(most time.Duration) bool {
	h.mu.Lock()
	all := append([]*fakeWorker(nil), h.workers...)
	h.mu.Unlock()
	late := time.After(most)
	for _, w := range all {
		select {
		case <-w.gone:
		case <-late:
			return false
		}
	}
	return true
}

func (h *fakeHost) Leftovers() Leftovers {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.left == nil {
		h.left = newLeft()
	}
	return h.left
}

func newHost() *fakeHost {
	return &fakeHost{wall: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), config: goodConfig(), console: 1, parentDone: make(chan struct{}), power: make(chan struct{}, 1),
		facts: Facts{Image: `C:\Users\Μαρία\ProxyLinkSupport.exe`, Created: 133790000000000000, Session: 1}}
}

func (h *fakeHost) do(what string) { h.mu.Lock(); h.did = append(h.did, what); h.mu.Unlock() }
func (h *fakeHost) Now() (time.Time, time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.wall, h.mono
}
func (h *fakeHost) Slept() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	was := h.slept
	if h.dozes {
		h.dozes = false
		h.wall, h.mono, h.slept = h.wall.Add(time.Minute), h.mono+time.Minute, h.slept+time.Minute
	}
	return was
}
func (h *fakeHost) Power() <-chan struct{} { return h.power }
func (h *fakeHost) ReadGuard() ([]byte, error) {
	if h.guard == "" {
		return nil, os.ErrNotExist
	}
	h.do("guard")
	if h.guardFails != 0 {
		h.guardFails--
		return nil, errors.New("sharing violation")
	}
	return []byte(h.guard), nil
}
func (h *fakeHost) Say(line string)             { h.mu.Lock(); h.said += line + "\n"; h.mu.Unlock() }
func (h *fakeHost) ConfigThere() bool           { h.mu.Lock(); defer h.mu.Unlock(); return !h.noConfig }
func (h *fakeHost) ReadConfig() ([]byte, error) { h.do("config"); return []byte(h.config), nil }
func (h *fakeHost) OpenParent(pid uint32) (Parent, error) {
	h.do(fmt.Sprint("parent ", pid))
	h.mu.Lock()
	parentErr := h.parentErr
	h.mu.Unlock()
	if parentErr != nil {
		return nil, parentErr
	}
	if pid != 1234 {
		return nil, errors.New("no such process")
	}
	return fakeParent{h}, nil
}
func (h *fakeHost) OpenLog() func(string, ...any) {
	h.do("log")
	return func(f string, a ...any) { h.mu.Lock(); fmt.Fprintf(&h.logged, f+"\n", a...); h.mu.Unlock() }
}
func (h *fakeHost) WritePub(b []byte) error {
	h.do("pub")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pub = append([]byte(nil), b...)
	return h.pubErr
}
func (h *fakeHost) SessionLock(sid uint32) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sid != 1 && h.signedIn[sid].who|0x20 != 'm' {
		return "another session was asked"
	}
	return h.lock
}

type fakeSignIn struct {
	who    byte
	active bool
}

// nobody: Windows' sign-in screen, as the who of a fakeSignIn.
const nobody = 0

func (h *fakeHost) SignIn(sid uint32) (who capture.SignIn, active bool, seat capture.Seat) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked++
	s, ok := h.signedIn[sid]
	switch who[0] = s.who; {
	case !ok:
		return who, false, capture.NotKnown
	case s.who == nobody:
		return who, s.active, capture.Nobody
	}
	return who, s.active, capture.Somebody
}
func (h *fakeHost) SignInGone(sid uint32, who capture.SignIn) (gone, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.signedIn[sid].who != who[0], !h.goneUnknown
}

// Account: a capital letter is the same person in a later sign-in.
func (h *fakeHost) Account(sid uint32) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.signedIn[sid]; ok && s.who != nobody && !h.noAccount {
		return "S-1-5-21-" + string(s.who|0x20), nil
	}
	return "", xfer.ErrNoUser
}
func (h *fakeHost) SignedOut(token [16]byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.signedOut && token[1] == 0x11
}
func (h *fakeHost) Console() uint32 { h.mu.Lock(); defer h.mu.Unlock(); return h.console }
func (h *fakeHost) Platform(sid uint32, pin svcpipe.Pin, _ string, personEnd, noticeLost func(), _ func(string, ...any)) svcpipe.Platform {
	h.mu.Lock()
	h.person, h.lost = personEnd, noticeLost
	h.bars = append(h.bars, fmt.Sprintf("session %d, pin %d", sid, pin))
	h.mu.Unlock()
	return fakePlatform{h: h}
}
func (h *fakeHost) Files(sid uint32, wide bool, _ func(string, ...any)) (Files, error) {
	h.do(fmt.Sprint("files ", sid))
	h.wide = wide
	return h.files, h.filesErr
}
func (h *fakeHost) Clipboard(sid uint32, _ func(string, ...any)) error {
	h.do(fmt.Sprint("clipboard ", sid))
	return h.clipErr
}
func (h *fakeHost) LetGo(sid uint32, _ func(string, ...any)) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	alive := 0
	for _, w := range h.workers {
		select {
		case <-w.gone:
		default:
			alive++
		}
	}
	h.letGos = append(h.letGos, fmt.Sprintf("session %d, %d workers running", sid, alive))
	if h.letGoFails > 0 {
		h.letGoFails--
		return 0, errors.New("let-go did not end within 2s")
	}
	return 2, nil
}
func (h *fakeHost) StartWorker(sid uint32, srv *svcpipe.Server, files *xfer.Service, _ func(string, ...any)) (Worker, error) {
	h.mu.Lock()
	h.piped = append(h.piped, files)
	h.mu.Unlock()
	h.do(fmt.Sprint("worker ", sid))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.startErr != nil {
		return nil, h.startErr
	}
	w := &fakeWorker{srv: srv, done: make(chan uint32, 1), h: h, gone: make(chan struct{})}
	h.workers = append(h.workers, w)
	return w, nil
}

type fakeParent struct{ h *fakeHost }

func (p fakeParent) Facts() (Facts, error) { return p.h.facts, p.h.factsErr }
func (p fakeParent) Done() <-chan struct{} { return p.h.parentDone }
func (p fakeParent) Close()                { p.h.mu.Lock(); p.h.parentClosed = true; p.h.mu.Unlock() }
func (p fakeParent) Gone() bool {
	select {
	case <-p.h.parentDone:
		return true
	default:
		return false
	}
}

type run struct {
	t           *testing.T
	h           *fakeHost
	stop, moved chan struct{}
	code        chan uint32
}

func start(t *testing.T, h *fakeHost) *run {
	r := &run{t: t, h: h, stop: make(chan struct{}), moved: make(chan struct{}), code: make(chan uint32, 1)}
	go func() { r.code <- Run(h, r.stop, r.moved) }()
	return r
}

// pass: that much time in steps of a second, with one look of the loop at each. Says whether the
// service ended, and after how long.
func (r *run) pass(d time.Duration) (code uint32, after time.Duration, ended bool) {
	r.t.Helper()
	for after < d {
		r.h.mu.Lock()
		r.h.wall, r.h.mono = r.h.wall.Add(time.Second), r.h.mono+time.Second
		r.h.mu.Unlock()
		after += time.Second
		if code, ended = r.look(); ended {
			return
		}
	}
	return
}

// look: one more look of the loop, whose decision is known when this returns.
func (r *run) look() (uint32, bool) {
	r.t.Helper()
	for i := 0; i < 2; i++ { // the second is taken only after everything the first caused
		select {
		case r.moved <- struct{}{}:
		case c := <-r.code:
			return c, true
		case <-time.After(5 * time.Second):
			r.t.Fatal("the loop does not look")
		}
	}
	return 0, false
}

func (r *run) worker() *fakeWorker {
	r.t.Helper()
	for i := 0; i < 500; i++ {
		r.h.mu.Lock()
		n := len(r.h.workers)
		if n > 0 && !r.h.workers[n-1].killed {
			w := r.h.workers[n-1]
			r.h.mu.Unlock()
			return w
		}
		r.h.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	r.t.Fatal("no worker")
	return nil
}

func (w *fakeWorker) say(word byte) { w.srv.Handle(svcpipe.TLink, []byte{word}) }

func (r *run) ends(want uint32) {
	r.t.Helper()
	select {
	case c := <-r.code:
		if c != want {
			r.t.Fatalf("ended with %d (%s), want %d (%s)\n%s", c, Why(c), want, Why(want), r.h.log())
		}
	case <-time.After(5 * time.Second):
		r.t.Fatalf("did not end, want %d (%s)", want, Why(want))
	}
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if !r.h.parentClosed {
		r.t.Error("the parent's handle was not closed")
	}
}

func (r *run) set(f func(h *fakeHost)) { r.h.mu.Lock(); f(r.h); r.h.mu.Unlock() }

func TestFirstActsInOrder(t *testing.T) {
	r := start(t, newHost())
	w := r.worker()
	if got := strings.Join(r.h.acts(), ", "); got != "config, parent 1234, log, pub, worker 1" {
		t.Fatalf("order: %s", got)
	}
	if len(r.h.pubBin()) != 53 || !bytes.HasPrefix(r.h.pubBin(), []byte("PLSP\x01\x00\x11\x22\x33")) {
		t.Fatalf("%x", r.h.pubBin())
	}
	if w.srv.Product != nil || w.srv.Support == nil || w.srv.Device != "s157" || w.srv.Support.Identity.Session != 1 {
		t.Fatal("the worker's pipe is not a support session's")
	}
	if strings.Contains(r.h.log(), "001122") {
		t.Fatal("the start token is in the log")
	}
	close(r.stop)
	r.ends(ExitStopped)
	if !w.dead() {
		t.Fatal("the worker was left running")
	}
}

// The tool deletes our folder when the service has ended: so the worker is gone by then, also one that was
// ended earlier and replaced. One that never goes holds the service up for goneWait and no longer.
func TestTheServiceOutlivesItsWorker(t *testing.T) {
	for _, dies := range []time.Duration{300 * time.Millisecond, -1} {
		h := newHost()
		h.dies = dies
		r := start(t, h)
		w := r.worker()
		t0 := time.Now()
		close(r.stop)
		r.ends(ExitStopped)
		took := time.Since(t0)
		if dies < 0 {
			if took < goneWait || took > goneWait+letGoWait+time.Second || !strings.Contains(h.log(), "was still there after 1s") {
				t.Errorf("it took %s\n%s", took, h.log())
			}
			continue
		}
		select {
		case <-w.gone:
		default:
			t.Error("the service ended before its worker")
		}
		if took > goneWait || strings.Contains(h.log(), "still there") {
			t.Errorf("it took %s\n%s", took, h.log())
		}
	}
}

// runOnce: a run that must end by itself.
func runOnce(t *testing.T, h *fakeHost) uint32 {
	t.Helper()
	stop, code := make(chan struct{}), make(chan uint32, 1)
	go func() { code <- Run(h, stop, nil) }()
	select {
	case c := <-code:
		return c
	case <-time.After(5 * time.Second):
		close(stop)
		<-code
		t.Error("it went on")
		return 0
	}
}

// Whatever does not fit: refused, and before the parent was checked nothing is written, logged,
// looked up or started.
func TestNothingBeforeTheParentWasChecked(t *testing.T) {
	for name, change := range map[string]func(*fakeHost){
		"an extra key":          func(h *fakeHost) { h.config = strings.Replace(h.config, `"v":1`, `"v":1,"x":1`, 1) },
		"another pid":           func(h *fakeHost) { h.config = strings.Replace(h.config, `1234`, `1235`, 1) },
		"another creation time": func(h *fakeHost) { h.facts.Created++ },
		"another program":       func(h *fakeHost) { h.facts.Image = `C:\Windows\explorer.exe` },
		"another session":       func(h *fakeHost) { h.facts.Session = 2 },
		"a parent that ended":   func(h *fakeHost) { close(h.parentDone) },
	} {
		h := newHost()
		change(h)
		if code := runOnce(t, h); code != ExitRefused {
			t.Errorf("%s: ended with %d", name, code)
		}
		if got := strings.Join(h.acts(), ", "); strings.TrimRight(got, "0123456789") != "config, parent " && got != "config" {
			t.Errorf("%s: did %s", name, got)
		}
		if h.pubBin() != nil || h.started() != 0 {
			t.Errorf("%s: something was written or started", name)
		}
	}
}

func TestRefusedWithoutPubBin(t *testing.T) {
	h := newHost()
	h.pubErr = errors.New("the file exists")
	if code := runOnce(t, h); code != ExitRefused || h.started() != 0 {
		t.Fatalf("%d, %v", code, h.acts())
	}
}

// The notice is gone for good while a technician watches: his window ends with its worker, the support
// session does not. A word about an earlier window changes nothing.
func TestNoNoticeNoWindow(t *testing.T) {
	h := newHost()
	r := start(t, h)
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.look()
	h.lost()
	r.look()
	if !w.dead() {
		t.Fatal("the technician goes on with no notice on the screen")
	}
	old := h.lost
	if code, _, ended := r.pass(3 * time.Second); ended {
		t.Fatalf("ended with %d", code)
	}
	if h.started() != 2 {
		t.Fatalf("%d workers", h.started())
	}
	w2 := r.worker()
	old()
	r.look()
	if w2.dead() {
		t.Fatal("the new window was ended for the old one's notice")
	}
	if q, _, _ := w2.srv.Health(); q != 0 {
		t.Fatalf("it counts as %d faults of the worker", q)
	}
	r.h.person()
	r.ends(ExitPersonEnd)
}

// Ctrl+Alt+Del goes to whichever session has the console, so it is the server of the worker's own pipe
// that must ask first.
func TestCtrlAltDelStaysInThePinnedSession(t *testing.T) {
	h := newHost()
	r := start(t, h)
	p := r.worker().srv.P
	sent := func() int { h.mu.Lock(); defer h.mu.Unlock(); return h.sas }
	if err := p.CtrlAltDel(); err != nil || sent() != 1 {
		t.Fatalf("in the pinned session: %v, sent %d", err, sent())
	}
	for _, other := range []uint32{2, NoSession} {
		r.set(func(h *fakeHost) { h.console = other })
		if err := p.CtrlAltDel(); err == nil || sent() != 1 {
			t.Fatalf("session %d has the console: %v, sent %d", other, err, sent())
		}
	}
	r.set(func(h *fakeHost) { h.console = 1 })
	close(r.stop)
	r.ends(ExitStopped)
}

func TestPersonEnd(t *testing.T) {
	r := start(t, newHost())
	r.worker()
	r.h.person()
	r.ends(ExitPersonEnd)
}

func TestToolGone(t *testing.T) {
	r := start(t, newHost())
	r.worker()
	close(r.h.parentDone)
	r.ends(ExitToolGone)
}

func TestExpiredByAFiveMinuteClockJump(t *testing.T) {
	for name, jump := range map[string]func(h *fakeHost){
		"the wall clock was set": func(h *fakeHost) { h.wall = h.wall.Add(5 * time.Minute) },
		"the PC slept":           func(h *fakeHost) { h.mono += 5 * time.Minute; h.wall = h.wall.Add(5 * time.Minute) },
	} {
		h := newHost()
		h.config = strings.Replace(h.config, "3540000", "240000", 1) // 4 minutes
		r := start(t, h)
		r.worker().say(svcpipe.LinkUp)
		if _, _, ended := r.pass(30 * time.Second); ended {
			t.Fatal("too early")
		}
		r.set(jump)
		r.ends(ExitExpired)
		_ = name
	}
	h := newHost()
	h.config = strings.Replace(h.config, "3540000", "240000", 1)
	r := start(t, h)
	r.worker().say(svcpipe.LinkUp)
	r.set(func(h *fakeHost) { h.wall = h.wall.Add(-5 * time.Minute) }) // set back: gains nothing
	code, after, ended := r.pass(10 * time.Minute)
	if !ended || code != ExitExpired || after != 4*time.Minute {
		t.Fatalf("set back: code %d after %s", code, after)
	}
}

func TestNoRenewal(t *testing.T) {
	r := start(t, newHost())
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.look()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady | svcpipe.LinkRanOut)
	r.ends(ExitNoRenewal)
}

// At the end of the session's time its last grant runs out in the same moment, and it is the time that
// is up. Ten seconds count as that moment and no more: earlier than that a renewal was missing.
func TestTheLastGrantRunsOutWithTheSession(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		want uint32
	}{{30 * time.Minute, ExitNoRenewal}, {time.Minute, ExitNoRenewal}, {11 * time.Second, ExitNoRenewal},
		{10 * time.Second, ExitExpired}, {9 * time.Second, ExitExpired}, {time.Second, ExitExpired}} {
		h := newHost() // 59 minutes
		r := start(t, h)
		w := r.worker()
		w.say(svcpipe.LinkUp | svcpipe.LinkReady)
		r.look()
		r.set(func(h *fakeHost) { d := 59*time.Minute - c.left; h.wall, h.mono = h.wall.Add(d), h.mono+d })
		if code, ended := r.look(); ended {
			t.Fatalf("%s left: ended with %d while the grant held", c.left, code)
		}
		w.say(svcpipe.LinkUp | svcpipe.LinkReady | svcpipe.LinkRanOut)
		select {
		case code := <-r.code:
			if code != c.want {
				t.Errorf("the grant ran out with %s left: ended with %d (%s), want %d (%s)", c.left, code, Why(code), c.want, Why(c.want))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s left: did not end", c.left)
		}
	}
}

func TestNoIngest(t *testing.T) {
	r := start(t, newHost())
	r.worker()
	code, after, ended := r.pass(time.Hour)
	if !ended || code != ExitNoIngest || after != time.Minute {
		t.Fatalf("before ready: code %d after %s", code, after)
	}
	r = start(t, newHost())
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	if _, _, ended := r.pass(10 * time.Minute); ended {
		t.Fatal("ended while connected")
	}
	w.say(svcpipe.LinkReady)
	code, after, ended = r.pass(time.Hour)
	if !ended || code != ExitNoIngest || after != 5*time.Minute {
		t.Fatalf("after ready: code %d after %s", code, after)
	}
}

func TestARefusedGrantEndsIt(t *testing.T) {
	r := start(t, newHost()) // the worker's word
	r.worker().say(svcpipe.LinkUp | svcpipe.LinkRefused)
	r.ends(ExitRefused)
	r = start(t, newHost()) // the service's own check
	r.worker().srv.Support.Refused("the wrong label")
	r.ends(ExitRefused)
}

func TestConsoleMovesAndComesBack(t *testing.T) {
	h := newHost()
	r := start(t, h)
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.look()
	r.set(func(h *fakeHost) { h.console = 2 })
	t0 := time.Now()
	r.moved <- struct{}{} // Windows' notification
	for !w.dead() {
		if time.Since(t0) > 500*time.Millisecond {
			t.Fatal("the picture was not stopped within 500 ms")
		}
		time.Sleep(time.Millisecond)
	}
	if _, _, ended := r.pass(29 * time.Second); ended {
		t.Fatal("ended before 30 s")
	}
	if h.started() != 1 {
		t.Fatal("a worker was started in another user's session")
	}
	w.say(svcpipe.LinkRanOut) // a word of the dead worker: nobody's
	r.set(func(h *fakeHost) { h.console = 1 })
	if code, _, ended := r.pass(3 * time.Second); ended {
		t.Fatalf("ended with %d after the console came back", code)
	}
	if w2 := r.worker(); w2 == w || w2.srv.Support.Identity.Seed != w.srv.Support.Identity.Seed || h.started() != 2 {
		t.Fatal("not one new worker with the same key")
	}
	if did := h.acts(); did[len(did)-1] != "worker 1" {
		t.Fatal(did)
	}
	// and away for good, with nobody telling us
	r.set(func(h *fakeHost) { h.console = NoSession })
	code, after, ended := r.pass(time.Minute)
	if !ended || code != ExitSessionMoved || after < 29*time.Second || after > 31*time.Second {
		t.Fatalf("code %d after %s", code, after)
	}
}

func TestWorkerEndsThreeTimes(t *testing.T) {
	h := newHost()
	r := start(t, h)
	for i := 1; i <= 3; i++ {
		w := r.worker()
		if h.started() != i {
			t.Fatalf("%d workers", h.started())
		}
		if q, _, _ := w.srv.Health(); q != i-1 {
			t.Fatalf("worker %d is told %d quick ends", i, q)
		}
		r.set(func(h *fakeHost) { w.killed = true }) // so worker() waits for the next
		w.done <- 1
		if i < 3 {
			if code, _, ended := r.pass(10 * time.Second); ended {
				t.Fatalf("ended with %d after %d", code, i)
			}
		}
	}
	r.ends(ExitCrash)
	if Why(ExitCrash) != "crash" {
		t.Fatal("not a crash")
	}

	h = newHost()
	h.startErr = errors.New("access denied")
	r = start(t, h)
	if code, _, ended := r.pass(time.Minute); !ended || code != ExitCrash {
		t.Fatalf("a worker that cannot be started: %d", code)
	}
}
