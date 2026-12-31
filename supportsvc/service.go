// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Host is Windows, or a test. The order Run calls it in is part of the contract: ReadConfig,
// OpenParent, and only when both fit anything that writes or starts something.
type Host interface {
	// Slept: how long this PC was asleep since Windows started, hibernation and the hybrid shutdown of Fast Startup
	// included. It grows whether or not Windows told anybody.
	Slept() time.Duration
	// Power: Windows says that the PC goes to sleep now, or that it woke. nil: it never says so.
	Power() <-chan struct{}
	// ReadGuard: guard.json, asked as strictly as config.json. os.ErrNotExist: there is none.
	ReadGuard() ([]byte, error)
	// ConfigThere: config.json is written, whole.
	ConfigThere() bool
	// Now: the wall clock, and a clock that counts sleep and never goes backwards.
	Now() (wall time.Time, mono time.Duration)
	ReadConfig() ([]byte, error)
	OpenParent(pid uint32) (Parent, error) // ErrToolGone: there is no such process any more
	// OpenLog: service.log in the own folder, after the parent or guard.json was checked. Asked again it is the same.
	OpenLog() func(string, ...any)
	// Say is for whoever listens to Windows' debug output, when there is no log.
	Say(line string)
	WritePub(b []byte) error
	Console() uint32 // the session that has the console now, NoSession = none
	// SignIn: who is signed in at that session, and is the session active: in front of a person, at the PC or through
	// Remote Desktop.
	SignIn(session uint32) (who capture.SignIn, active bool, seat capture.Seat)
	// SignInGone: did that sign-in, which had this session, end? ok false: Windows did not say.
	SignInGone(session uint32, who capture.SignIn) (gone, ok bool)
	// Account: whose Windows account is signed in at that session (a SID). An error: nobody's, or Windows did not say.
	Account(session uint32) (string, error)
	// SignedOut: the tool of this session wrote, as its last act, that Windows signs its person out.
	SignedOut(token [16]byte) bool
	// Platform: the notice and Ctrl+Alt+Del for one worker. personEnd: End session was pressed.
	// noticeLost: the notice is gone while the technician's window is open, and stays gone. pin: of whom the screen is.
	Platform(session uint32, pin svcpipe.Pin, lang string, personEnd, noticeLost func(), logf func(string, ...any)) svcpipe.Platform
	// Files: Windows' side of files for the person signed in at that session. Asked for once, and only
	// when the config says files.
	Files(session uint32, wide bool, logf func(string, ...any)) (Files, error)
	// Clipboard: this session may have the clipboard, for the person signed in at that Windows session now.
	// Asked for once, before the first worker, and only when the config says clipboard. An error: Windows
	// did not say who that is, and there is no clipboard; everything else works.
	Clipboard(session uint32, logf func(string, ...any)) error
	// SessionLock: "" when Windows says that this Windows session is unlocked; else a word for the log: it is
	// locked, or Windows did not say.
	SessionLock(session uint32) string
	// StartWorker starts the worker in that session and serves its pipe with srv until it is gone. files:
	// it gets a second pipe, served with files. nil: it gets none.
	StartWorker(session uint32, srv *svcpipe.Server, files *xfer.Service, logf func(string, ...any)) (Worker, error)
	// LetGo lets go of the mouse buttons and of Ctrl, Shift, Alt and Win, those that are down, in that Windows
	// session: for a worker that ended without doing it. n: how many. It takes letGoLimit at most.
	LetGo(session uint32, logf func(string, ...any)) (n int, err error)
	// Gone waits until every worker, notice and clipboard helper that was started is gone, never longer than most.
	// false: one was still there.
	Gone(most time.Duration) bool
	// Leftovers: asked for once, when everything above has ended and the tool is gone.
	Leftovers() Leftovers
}

// Parent is the process that started us, through ONE handle that is kept.
type Parent interface {
	Facts() (Facts, error)
	Gone() bool
	Done() <-chan struct{} // closed when it ended
	Close()
}

// Worker is one running worker. Kill ends it by force and does not wait; endWorker and close are the
// callers, and close waits (Host.Gone). Done gives its exit code once.
type Worker interface {
	Done() <-chan uint32
	Kill()
}

const (
	tickEvery = 250 * time.Millisecond
	// AwayLimit: how long a session that does not follow the screen may be without its own.
	AwayLimit = 30 * time.Second
	// settle: the screen is the same person's this long before a worker starts there.
	settle = time.Second
	// SignOutLimit: how long Windows may take to end the sign-in of a person whose tool said that they sign out.
	SignOutLimit = 2 * time.Minute
	// signOutHold: how long nothing is shown after the tool said that Windows signs its person out. When the person is still
	// there after it, another program holds the sign-out up, and the technician has to see what it asks.
	signOutHold = 5 * time.Second
	// overWait: how long the worker has to tell our server that the support session is over.
	overWait = 400 * time.Millisecond
	// expiryGrace: a grant never lasts longer than the session, so at its end the two run out together.
	// Within this it is the session's time that is up, not a missing renewal. Not longer either: a grant
	// that ran out earlier is a fault, and the support tool has to hear of it.
	expiryGrace = 10 * time.Second
	// sleptAtAll: the two clocks behind Host.Slept are not read in the same moment. Less than this is no sleep.
	sleptAtAll = time.Second
	// letGoWait: how long a worker that is ended by force has to let go of the keys and mouse buttons the
	// technician holds down. It is all that End session can take longer because of it, also when the
	// worker hangs; a healthy one answers in a few milliseconds.
	letGoWait = 200 * time.Millisecond
	// letGoLimit: what the process gets that lets go for a worker that did not.
	letGoLimit = 2 * time.Second
	// leaveWait: how long the worker has to say to our server that the technician's window ended, when
	// another Windows session took the console. No picture goes out and nothing is typed meanwhile: the
	// worker itself asks for the console around each (streamer.Support). With it the window is over
	// within the 500 ms the contract gives.
	leaveWait = 400 * time.Millisecond
	// answerWait: how long the worker then has to pass on the answer of a rename or a delete.
	answerWait = 200 * time.Millisecond
	giveUp     = 3 // workers in a row that ended soon after their start, or could not be started
)

// Run is the whole life of the service. stop: the service manager asked. moved: Windows said that the
// console changed; it only makes the next look come sooner. Returns the exit code. When the tool that started it
// is gone at the end, whatever the end was, it first removes what the tool left (leftovers.go).
func Run(h Host, stop, moved <-chan struct{}) uint32 {
	w, g, logf := watch(h, stop)
	tool, toolGone, code := g.Tool.PID, w == toolWent, ExitRefused
	switch w {
	case askedToStop:
		return ExitStopped
	case toolWent:
		code = ExitToolGone
	case settingsCame:
		s, err := begin(h)
		toolGone = errors.Is(err, ErrToolGone)
		if s != nil {
			logf, tool = s.logf, s.cfg.Tool.PID
			if err != nil {
				s.logf("support: refused: %v", err)
			} else {
				code = s.run(stop, moved)
			}
			toolGone = s.close(Why(code))
		}
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	select {
	case <-stop: // whoever asked for the stop does the rest
	default:
		if toolGone {
			tidyUp(h.Leftovers(), tool, stop, tidyEvery, logf)
		}
	}
	return code
}

// ErrToolGone: the tool ended before this service had looked at it.
var ErrToolGone = errors.New("parent: it ended")

func (s *service) run(stop, moved <-chan struct{}) uint32 {
	s.logf("support: session %d, begun at Windows session %d, %s left", s.cfg.Support, s.cfg.Session, s.left().Round(time.Second))
	code, why := s.loop(stop, moved)
	s.logf("support: ending with %d (%s): %s", code, Why(code), why)
	return code
}

type service struct {
	h      Host
	logf   func(string, ...any)
	cfg    Config
	parent Parent
	expiry Expiry
	key    ed25519.PrivateKey

	first   screen           // of the person who said yes (screen.go)
	account string           // the SID of that person's Windows account; "": not known
	on      screen           // what w shows
	tried   screen           // what the last start was for
	seen    []capture.SignIn // everybody whose screen was shown, the first person first
	noted   bool             // the tool said that Windows signs the first person out
	until   time.Duration    // until then nothing is shown of the first person's (signOutHold)
	solo    bool             // the first person signed out and the tool ended with them: this service alone ends the session
	slept   time.Duration    // Host.Slept at the last look
	off     string           // the PC slept, or is about to, after the tool's note of a sign-out: what said so

	person chan struct{} // End session was pressed
	poke   chan struct{} // something below changed

	mu      sync.Mutex
	gen     int  // which worker is the current one
	link    byte // its link word
	ready   bool // the first ready was said, by whichever worker
	refused string
	lock    string // what SessionLock said last
	lost    int    // the worker (its gen) whose notice is gone for good; 0 = none

	files *files // nil: the config says no files

	w       Worker
	srv     *svcpipe.Server // of w
	started time.Duration
	pol     *winsvc.RestartPolicy
	board   *winsvc.HealthBoard
	down    bool   // w ended, and somebody waited for it (ended)
	failed  int    // starts that failed in a row
	owes    []debt // a worker that showed it ended and did not say that it let go of what the technician held
}

// begin: the first acts, in the order of the contract. An error is "refused". The returned service is
// non-nil from the moment there is a log.
func begin(h Host) (*service, error) {
	slept := h.Slept()
	wall, mono := h.Now()
	raw, err := h.ReadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(raw, Version)
	if err != nil {
		return nil, err
	}
	expiry, err := NewExpiry(cfg.Expires, wall, mono)
	if err != nil {
		return nil, err
	}
	parent, err := h.OpenParent(cfg.Tool.PID)
	if err != nil {
		return nil, err
	}
	f, err := parent.Facts()
	if err == nil {
		err = cfg.CheckTool(f)
	}
	if err == nil && parent.Gone() {
		err = ErrToolGone
	}
	if err != nil {
		parent.Close()
		return nil, err
	}

	s := &service{h: h, cfg: cfg, slept: slept, parent: parent, expiry: expiry, logf: h.OpenLog(),
		person: make(chan struct{}, 1), poke: make(chan struct{}, 1), board: &winsvc.HealthBoard{}, pol: winsvc.NewRestartPolicy()}
	s.pol.GiveUp = giveUp
	s.first = firstScreen(h, cfg.Session, cfg.GoesOn)
	for end := time.Now().Add(namesWait); cfg.GoesOn && s.first.pin == svcpipe.PinConsole && time.Now().Before(end); {
		time.Sleep(tickEvery) // Windows did not say in that moment who is signed in, and the box said that the session goes on
		s.first = firstScreen(h, cfg.Session, cfg.GoesOn)
	}
	s.number(s.first)
	switch s.first.pin {
	case svcpipe.PinRemote:
		s.logf("support: the tool runs in a Remote Desktop session (%d): only that session is shown, for as long as this sign-in is in front of it", cfg.Session)
	case svcpipe.PinConsole:
		s.logf("support: only session %d is shown, while it has the console: Windows names nobody there, or the box was the one of Remote Desktop (goes_on %v)", cfg.Session, cfg.GoesOn)
	}
	if cfg.Files || cfg.Clipboard {
		s.nameAccount()
	}
	if cfg.Files {
		if s.files, err = newFiles(h, cfg, s.personInFront, s.logf); err != nil {
			return s, err
		}
	}
	if cfg.Clipboard {
		if err := h.Clipboard(cfg.Session, s.logf); err != nil {
			s.logf("support: no clipboard in this session: Windows did not say who is signed in: %v", err)
		}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return s, err
	}
	s.key = key
	if err := h.WritePub(PubBin(cfg.StartToken, key.Public().(ed25519.PublicKey))); err != nil {
		return s, fmt.Errorf("%s: %w", PubName, err)
	}
	return s, nil
}

// close is the end of the service, in this order: the clipboard ends, because a copy that hangs would hold up
// the worker's word that it let go; the files gate shuts, so nothing new begins, and at the
// same moment the worker is asked to let go; it stops the picture and all input with that. The deleting end
// of the files runs meanwhile, and a rename or a delete that was under way gets the time to finish. Neither
// the picture nor the keys wait for it: a worker that does not answer is ended at once, and one that does
// lives on without them, only to carry the answer of that rename or delete to our server. Last, every process
// that runs from our folder is waited for: the tool deletes the folder when the service has ended.
// toolGone: there is no tool any more that would. Then nobody tells our server either why it ended (why): the worker does.
func (s *service) close(why string) (toolGone bool) {
	if s.w != nil {
		s.srv.EndClipboard()
	}
	var files <-chan bool
	if s.files != nil {
		files = s.files.end()
	}
	acted := false
	if s.w != nil {
		if s.letGo() && files != nil {
			if acted, files = <-files, nil; acted {
				time.Sleep(answerWait)
			}
		}
		if s.parent.Gone() && s.srv.Over(why) {
			s.ended(overWait)
		}
		s.w.Kill()
		s.w = nil
	}
	if files != nil {
		<-files
	}
	s.gone()
	s.letGoForIt(true)
	toolGone = s.parent.Gone()
	s.parent.Close()
	clear(s.key)
	return toolGone
}

// gone: all of them side by side, within one goneWait.
func (s *service) gone() {
	ours := make(chan bool, 1)
	go func() { ours <- s.h.Gone(goneWait) }()
	if s.files != nil {
		s.files.gone()
	}
	if !<-ours {
		s.logf("support: the worker or the notice was still there after %s", goneWait)
	}
}

// endWorker ends the worker by force. Its window's files are ended beside it (files.go).
func (s *service) endWorker() {
	s.srv.EndClipboard() // as in close
	s.letGo()
	s.w.Kill()
	if len(s.owes) > 0 {
		s.ended(letGoLimit) // it can press nothing again
	}
	s.w = nil
	s.letGoForIt(false)
}

// ended: w ended within most. Done gives its word only once.
func (s *service) ended(most time.Duration) bool {
	if !s.down {
		select {
		case <-s.w.Done():
			s.down = true
		case <-time.After(most):
		}
	}
	return s.down
}

// signsOut: the tool wrote that Windows signs its person out, and waits a second before it lets Windows go on. Windows ends
// the worker of that sign-in without a word, so it is asked now to let go of the keys and to say its end to our server.
func (s *service) signsOut(now time.Duration) {
	s.noted, s.until = true, now+signOutHold
	if s.w == nil || s.on != s.first {
		return
	}
	s.srv.EndClipboard()
	told := s.srv.Leave() && s.ended(leaveWait)
	if !told {
		s.owe(s.on)
	}
	s.logf("support: Windows signs the first person out; that picture is stopped, and our server was told: %v", told)
	s.w.Kill()
	if !told {
		s.ended(letGoLimit)
	}
	s.w = nil
	s.newWorker()
	s.letGoForIt(false)
}

// letGoForIt: a worker crashed, was killed, did not answer or lost its screen, so nobody let go of what the technician held,
// and Windows keeps it down for the person there. Called when that worker is gone. It is done in the session where it was
// pressed and for the person it was pressed for: when that one is in front again, or last: at the end, wherever they
// are. What was held on the sign-in screen is let go of for the person who signed in there: it is the same session.
func (s *service) letGoForIt(last bool) {
	if len(s.owes) == 0 {
		return
	}
	front := s.front()
	owes := s.owes
	s.owes = nil
	for _, o := range owes {
		if front != o.screen && (front.session != o.session || o.pin != svcpipe.PinNobody) {
			if !last {
				s.owes = append(s.owes, o)
				continue
			}
			if who, _, seat := s.h.SignIn(o.session); seat != capture.Somebody || who != o.who {
				continue // signed out: nothing of that session is left, or somebody else has its number
			}
		}
		n, err := s.h.LetGo(o.session, s.logf)
		for o.tries++; err != nil && last && o.tries < letGoTries; o.tries++ {
			n, err = s.h.LetGo(o.session, s.logf)
		}
		switch {
		case err != nil:
			s.logf("support: what the technician held could not be let go of (try %d of %d): %v", o.tries, letGoTries, err)
			if !last && o.tries < letGoTries { // Windows is slow while the screen changes hands (seen): again before the next worker
				s.owes = append(s.owes, o)
			}
		case n > 0:
			s.logf("support: the worker was gone with %d keys or buttons down; they were let go of", n)
		}
	}
}

// debt: a screen where something is perhaps still held down, and how often letting go of it failed.
type debt struct {
	screen
	tries int
}

const letGoTries = 3

// owe: what the technician held on that screen was perhaps not let go of.
func (s *service) owe(o screen) {
	for i := range s.owes {
		if s.owes[i].screen == o {
			s.owes[i].tries = 0 // what was held there since then counts anew
			return
		}
	}
	s.owes = append(s.owes, debt{screen: o})
}

// letGo: the worker lets go of what the technician holds down: Windows would keep that key or button down
// for the person at the PC. When its screen went to somebody else it is not asked: nothing at all is
// sent to Windows then. It only says to our server that the window ended. true: it said that it let go.
func (s *service) letGo() bool {
	if s.here() {
		if s.srv.LetGo(letGoWait) {
			return true
		}
		s.logf("support: the worker did not say within %s that it let go of the keys: ended all the same", letGoWait)
		s.owe(s.on)
		return false
	}
	s.owe(s.on)
	if s.srv.Leave() {
		s.ended(leaveWait)
	}
	return false
}

// wentOff: is the session over because the PC was switched off or slept, and what said so? "": no. Only when the tool is
// gone: then nobody at the PC has a window of ours that says that a session is open, and "Shut down" with Fast Startup does
// not end this service: Windows keeps it in memory and goes on with it at the next start. A PC that sleeps while the person
// is signed in, with the tool open, goes on. told: Windows said that it sleeps or woke. The clocks say it as well, when
// Windows does not.
func (s *service) wentOff(told bool) string {
	slept := s.h.Slept()
	if slept-s.slept >= sleptAtAll {
		slept = s.h.Slept() // once more: this process itself can stop for a while between the two clocks
	}
	sign := ""
	switch {
	case told:
		sign = "Windows said so"
	case slept-s.slept >= sleptAtAll:
		sign = "the clocks say so"
	}
	s.slept = slept
	gone := s.parent.Gone()
	if sign != "" && s.off == "" && (gone || s.noted || s.follows() && s.h.SignedOut(s.cfg.StartToken)) {
		s.off = sign // a note without the tool's end: Windows is about to end the tool, and the session with it
	}
	if !gone || s.off == "" {
		return ""
	}
	return "the PC was switched off or slept (" + s.off + "), and the tool is gone"
}

// here: is what the worker shows still what may be shown?
func (s *service) here() bool { return s.front() == s.on }

// signingOut: the tool is gone. May the session go on without it? Only when the tool wrote that Windows signs its person
// out, and Windows says that this sign-in is gone: a tool that was killed or crashed ends the session, whatever it wrote.
// why: it may not. waited: how long Windows has not said so.
func (s *service) signingOut(waited time.Duration) (why string) {
	if !s.follows() || !s.h.SignedOut(s.cfg.StartToken) {
		return "the program that started this service ended"
	}
	if gone, ok := s.h.SignInGone(s.first.session, s.first.who); gone && ok {
		s.solo = true
		s.logf("support: the first person signed out; the session goes on, and this service ends it")
	} else if waited >= SignOutLimit {
		return "the program that started this service said that its person signs out, and they did not"
	}
	return ""
}

func (s *service) left() time.Duration { return s.expiry.Left(s.h.Now()) }

func (s *service) loop(stop, moved <-chan struct{}) (uint32, string) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	var reach Reach
	var away, back, leaving Counter
	back.Add(settle) // nothing moved yet
	seen := s.front()
	_, last := s.h.Now()
	power := false
	for {
		// Before everything else, so that a PC that wakes shows nothing and starts no worker.
		select {
		case <-s.h.Power():
			power = true
		default:
		}
		if why := s.wentOff(power); why != "" {
			return ExitStopped, why
		}
		power = false

		_, now := s.h.Now()
		step := now - last
		last = now

		// the screen first: a worker never outlives what it shows, whatever else is true
		front := s.front()
		if front != seen {
			seen = front
			back.Reset()
		}
		if s.follows() && !s.noted && s.h.SignedOut(s.cfg.StartToken) {
			s.signsOut(now)
		}
		if s.w != nil && front != s.on {
			s.endWorker()
			s.newWorker()
			s.logf("support: the screen of the PC changed hands; that picture is stopped. Now it is %s", s.words(front))
		}

		s.mu.Lock()
		link, ready, refused, lost := s.link, s.ready, s.refused, s.lost == s.gen
		s.mu.Unlock()
		left := s.left()
		select {
		case <-s.person:
			return ExitPersonEnd, "End session was pressed"
		default:
		}
		select {
		case <-stop:
			return ExitStopped, "the service manager asked"
		default:
		}
		if !s.solo && s.parent.Gone() {
			if why := s.signingOut(leaving.Add(step)); why != "" {
				return ExitToolGone, why
			}
		}
		switch {
		case s.parent.Gone() && link&svcpipe.LinkOver != 0:
			return ExitStopped, "our server says that the support session is over"
		case left <= 0:
			return ExitExpired, "the time of the support session is up"
		case refused != "":
			return ExitRefused, "a grant was refused: " + refused
		case link&svcpipe.LinkRefused != 0:
			return ExitRefused, "the worker refused a grant"
		case link&svcpipe.LinkRanOut != 0 && left <= expiryGrace:
			return ExitExpired, "the last grant ran out with the support session"
		case link&svcpipe.LinkRanOut != 0:
			return ExitNoRenewal, "the grant ran out while our server was connected"
		}

		if lost && s.w != nil {
			// Nobody at the PC sees any more that somebody watches, and there is no End session to press:
			// the window ends with its worker. The next one begins with a notice of its own.
			s.endWorker()
			s.newWorker()
			back.Reset()
			s.logf("support: the technician's window was ended: the notice is gone from the screen")
		}

		shows := front != screen{}
		if shows || s.follows() { // one that follows the screen is never away, and its time without our server always counts
			away.Reset()
			if reach.Step(step, link&svcpipe.LinkUp != 0, ready) {
				return ExitNoIngest, fmt.Sprintf("our server was not reached for too long (ready was said: %v)", ready)
			}
		} else if away.Add(step) >= AwayLimit {
			return ExitSessionMoved, "the session was not in front of its person for " + AwayLimit.String()
		}
		if shows && back.Add(step) >= settle && s.w == nil && (front != s.first || now >= s.until) {
			s.letGoForIt(false)
			if why := s.wentOff(false); why != "" { // it can have slept in the middle of this look
				return ExitStopped, why
			}
			if why := s.start(now, front); why != "" {
				return ExitCrash, why
			}
		}

		var ended <-chan uint32
		if s.w != nil {
			ended = s.w.Done()
		}
		tool := s.parent.Done()
		if s.parent.Gone() {
			tool = nil // known by now
		}
		select {
		case code := <-ended:
			s.w = nil
			s.owe(s.on) // it ended by itself or by somebody else: it was not asked to let go
			s.letGoForIt(false)
			s.newWorker()
			_, now := s.h.Now()
			s.logf("%s", winsvc.WorkerEnded(s.pol, s.board, epoch(now), now-s.started, code))
			if s.pol.GaveUp() {
				return ExitCrash, "the worker ended too often"
			}
		case <-tick.C:
		case <-moved:
		case <-s.poke:
		case <-s.h.Power():
			power = true
		case <-stop:
		case <-tool:
		}
	}
}

// epoch: the policy and the board take a time.Time; ours is the clock that counts sleep.
func epoch(d time.Duration) time.Time { return time.Unix(0, 0).Add(d) }

// newWorker: what the last worker said about its connection is over. Ready stays.
func (s *service) newWorker() (gen int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.link &= svcpipe.LinkRefused | svcpipe.LinkOver // these two are never taken back
	return s.gen
}

func (s *service) wake() {
	select {
	case s.poke <- struct{}{}:
	default:
	}
}

// start: a worker for that screen, when the policy allows one now. why: no more of them.
func (s *service) start(now time.Duration, of screen) (why string) {
	// Windows ends the worker of a session that is signed out before anybody can say that the screen changed hands. That is
	// no quick end: with one counted the next worker is not ready for our server until it has lived a minute.
	if of != s.tried {
		s.tried = of
		s.pol.Afresh(epoch(now))
	}
	if !s.pol.MayStart(epoch(now)) {
		return ""
	}
	gen := s.newWorker()
	s.board.Publish(s.pol.Quick(), epoch(now), s.pol.Healthy)
	srv := s.server(gen, of)
	w, err := s.h.StartWorker(of.session, srv, s.files.service(), s.logf)
	if err != nil {
		s.failed++
		if s.failed >= giveUp {
			return "the worker could not be started: " + err.Error()
		}
		s.logf("support: start the worker: %v (again in %s)", err, s.pol.StartFailed(epoch(now)))
		return ""
	}
	s.pol.Started()
	s.w, s.srv, s.on, s.started, s.failed, s.down = w, srv, of, now, 0, false
	s.logf("support: the picture is %s", s.words(of))
	return ""
}

// server answers one worker. Everything it decides on is this service's own: the id, the key's
// fingerprint, the grant key, its own nonces.
func (s *service) server(gen int, of screen) *svcpipe.Server {
	id := svcpipe.SupportIdentity{ID: s.cfg.Support, RelayPub: s.cfg.RelayPublic, GrantPub: s.cfg.GrantPublic,
		Session: of.session, Pin: of.pin, SignIn: of.who, Person: s.number(of), Ingest: s.cfg.Ingest}
	copy(id.Seed[:], s.key.Seed())
	p := s.h.Platform(of.session, of.pin, s.cfg.Lang, func() {
		select {
		case s.person <- struct{}{}:
		default:
		}
		s.wake()
	}, func() {
		s.mu.Lock()
		s.lost = gen
		s.mu.Unlock()
		s.wake()
	}, s.logf)
	srv := &svcpipe.Server{
		P:        pinned{Platform: p, s: s, of: of},
		GrantPub: append(ed25519.PublicKey(nil), s.cfg.GrantPublic[:]...),
		Device:   streamer.SupportDeviceID(s.cfg.Support),
		Logf:     s.logf,
		Support: &svcpipe.Support{ID: s.cfg.Support, KeySHA: plsg.KeySHA(s.key.Public().(ed25519.PublicKey)), Identity: id,
			Files: s.cfg.Files, Clipboard: s.cfg.Clipboard, Unlocked: s.unlocked,
			Link:    func(word byte) { s.said(gen, word) },
			Refused: func(why string) { s.refuse(why) }},
		Health: func() (int, int, int) {
			_, now := s.h.Now()
			quick, healthy := s.board.Answer(epoch(now))
			return quick, healthy, s.board.HungInARow()
		},
		Proved: s.board.Proved,
	}
	if s.files != nil {
		s.files.serves(srv)
	}
	return srv
}

// unlocked: may the clipboard be used as far as Windows knows: the first person has the screen and it is
// unlocked. Both are asked here as well, because a helper that runs already is not started again
// (pinned). The log has each change of the lock once; the service's loop says that the screen changed hands.
func (s *service) unlocked() bool {
	at, ok := s.personInFront()
	if !ok {
		return false
	}
	word := s.h.SessionLock(at)
	s.mu.Lock()
	changed := word != s.lock
	s.lock = word
	s.mu.Unlock()
	if changed && word != "" {
		s.logf("support: no copy and paste now: the Windows session is not known to be unlocked (%s)", word)
	} else if changed {
		s.logf("support: copy and paste again: the Windows session is unlocked")
	}
	return word == ""
}

func (s *service) said(gen int, word byte) {
	s.mu.Lock()
	if gen == s.gen {
		s.link = word
		s.ready = s.ready || word&svcpipe.LinkReady != 0
	}
	s.mu.Unlock()
	s.wake()
}

func (s *service) refuse(why string) {
	s.mu.Lock()
	if s.refused == "" {
		s.refused = why
	}
	s.mu.Unlock()
	s.wake()
}

// pinned: Ctrl+Alt+Del is input too, and it is the service that sends it. Windows gives it to the
// console session, whichever that is: so it is asked first whether what this worker shows is still there. And no clipboard
// helper starts for anybody but the first person (persons), or while the technician does not see their screen.
type pinned struct {
	svcpipe.Platform
	s  *service
	of screen
}

func (p pinned) CtrlAltDel() error {
	if p.of.pin == svcpipe.PinRemote || p.s.front() != p.of {
		return errors.New("another Windows session has the console")
	}
	return p.Platform.CtrlAltDel()
}

// SASPolicy: in a Remote Desktop session the technician's page has no Ctrl+Alt+Del to press, see CtrlAltDel.
func (p pinned) SASPolicy() string {
	if p.of.pin == svcpipe.PinRemote {
		return "none"
	}
	return p.Platform.SASPolicy()
}

func (p pinned) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if !p.s.persons(p.of) || p.s.front() != p.of {
		return nil, nil, nil, svcpipe.ErrNoUser
	}
	return p.Platform.StartHelper()
}
