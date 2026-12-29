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

	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Host is Windows, or a test. The order Run calls it in is part of the contract: ReadConfig,
// OpenParent, and only when both fit anything that writes or starts something.
type Host interface {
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
	// Service: is a service of this name registered, and in which state. "Not registered" must have been
	// said by Windows; everything else it answers is an error.
	Service(name string) (state string, registered bool, err error)
	WritePub(b []byte) error
	Console() uint32 // the session that has the console now, NoSession = none
	// Platform: the notice and Ctrl+Alt+Del for one worker. personEnd: End session was pressed.
	// noticeLost: the notice is gone while the technician's window is open, and stays gone.
	Platform(session uint32, lang string, personEnd, noticeLost func(), logf func(string, ...any)) svcpipe.Platform
	// Files: Windows' side of files for the person signed in at that session. Asked for once, and only
	// when the config says files.
	Files(session uint32, logf func(string, ...any)) (Files, error)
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
	// AwayLimit: how long another Windows session may have the console.
	AwayLimit = 30 * time.Second
	// settle: the console is back this long before a worker starts in it again.
	settle = 2 * time.Second
	// expiryGrace: a grant never lasts longer than the session, so at its end the two run out together.
	// Within this it is the session's time that is up, not a missing renewal. Not longer either: a grant
	// that ran out earlier is a fault, and the support tool has to hear of it.
	expiryGrace = 10 * time.Second
	// letGoWait: how long a worker that is ended by force has to let go of the keys and mouse buttons the
	// technician holds down. It is all that End session can take longer because of it, also when the
	// worker hangs; a healthy one answers in a few milliseconds.
	letGoWait = 200 * time.Millisecond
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
			toolGone = s.close()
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
	s.logf("support: session %d, pinned to Windows session %d, %s left", s.cfg.Support, s.cfg.Session, s.left().Round(time.Second))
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
	failed  int // starts that failed in a row
}

// begin: the first acts, in the order of the contract. An error is "refused". The returned service is
// non-nil from the moment there is a log.
func begin(h Host) (*service, error) {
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

	s := &service{h: h, cfg: cfg, parent: parent, expiry: expiry, logf: h.OpenLog(),
		person: make(chan struct{}, 1), poke: make(chan struct{}, 1), board: &winsvc.HealthBoard{}, pol: winsvc.NewRestartPolicy()}
	s.pol.GiveUp = giveUp
	if err := productHere(h); err != nil {
		return s, err
	}
	if cfg.Files {
		if s.files, err = newFiles(h, cfg, s.logf); err != nil {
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

// productHere: nil = this PC does not have our managed product. What decides is one thing alone: is the
// service ProxyLinkStream registered, in whatever state? Never the key HKLM\SOFTWARE\ProxyLink: our
// uninstall keeps it on purpose, and a PC that was cleaned of our product must get its picture. Never the
// agent's scheduled tasks either: they are the support tool's check.
func productHere(h Host) error {
	state, registered, err := h.Service(ProductName)
	switch {
	case err != nil:
		return fmt.Errorf("Windows did not say whether the service %s is registered: %w", ProductName, err)
	case registered:
		return fmt.Errorf("this PC has our managed product: the service %s is registered (%s)", ProductName, state)
	}
	return nil
}

// close is the end of the service, in this order: the clipboard ends, because a copy that hangs would hold up
// the worker's word that it let go; the files gate shuts, so nothing new begins, and at the
// same moment the worker is asked to let go; it stops the picture and all input with that. The deleting end
// of the files runs meanwhile, and a rename or a delete that was under way gets the time to finish. Neither
// the picture nor the keys wait for it: a worker that does not answer is ended at once, and one that does
// lives on without them, only to carry the answer of that rename or delete to our server. Last, every process
// that runs from our folder is waited for: the tool deletes the folder when the service has ended.
// toolGone: there is no tool any more that would.
func (s *service) close() (toolGone bool) {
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
		s.w.Kill()
		s.w = nil
	}
	if files != nil {
		<-files
	}
	s.gone()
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
	s.w = nil
}

// letGo: the worker lets go of what the technician holds down: Windows would keep that key or button down
// for the person at the PC. While another Windows session has the console it is not asked: nothing at all is
// sent to Windows then. It only says to our server that the window ended. true: it said that it let go.
func (s *service) letGo() bool {
	if s.h.Console() == s.cfg.Session {
		if s.srv.LetGo(letGoWait) {
			return true
		}
		s.logf("support: the worker did not say within %s that it let go of the keys: ended all the same", letGoWait)
	} else if s.srv.Leave() {
		select {
		case <-s.w.Done():
		case <-time.After(leaveWait):
		}
	}
	return false
}

func (s *service) left() time.Duration { return s.expiry.Left(s.h.Now()) }

func (s *service) loop(stop, moved <-chan struct{}) (uint32, string) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	var reach Reach
	var away, back Counter
	back.Add(settle) // nothing moved yet
	_, last := s.h.Now()
	for {
		_, now := s.h.Now()
		step := now - last
		last = now

		// the console first: while it is somebody else's, no worker lives, whatever else is true
		here := s.h.Console() == s.cfg.Session
		if !here && s.w != nil {
			s.endWorker()
			s.newWorker()
			s.logf("support: another Windows session has the console; the picture is stopped")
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
		switch {
		case s.parent.Gone():
			return ExitToolGone, "the program that started this service ended"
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

		if !here {
			back.Reset()
			if away.Add(step) >= AwayLimit {
				return ExitSessionMoved, "another Windows session has had the console for " + AwayLimit.String()
			}
		} else {
			away.Reset()
			if reach.Step(step, link&svcpipe.LinkUp != 0, ready) {
				return ExitNoIngest, fmt.Sprintf("our server was not reached for too long (ready was said: %v)", ready)
			}
			if back.Add(step) >= settle && s.w == nil {
				if why := s.start(now); why != "" {
					return ExitCrash, why
				}
			}
		}

		var ended <-chan uint32
		if s.w != nil {
			ended = s.w.Done()
		}
		select {
		case code := <-ended:
			s.w = nil
			s.newWorker()
			_, now := s.h.Now()
			s.logf("%s", winsvc.WorkerEnded(s.pol, s.board, epoch(now), now-s.started, code))
			if s.pol.GaveUp() {
				return ExitCrash, "the worker ended too often"
			}
		case <-tick.C:
		case <-moved:
		case <-s.poke:
		case <-stop:
		case <-s.parent.Done():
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
	s.link &= svcpipe.LinkRefused // a refusal is never forgotten
	return s.gen
}

func (s *service) wake() {
	select {
	case s.poke <- struct{}{}:
	default:
	}
}

// start: a worker in the pinned session, when the policy allows one now. why: no more of them.
func (s *service) start(now time.Duration) (why string) {
	if !s.pol.MayStart(epoch(now)) {
		return ""
	}
	gen := s.newWorker()
	s.board.Publish(s.pol.Quick(), epoch(now), s.pol.Healthy)
	srv := s.server(gen)
	w, err := s.h.StartWorker(s.cfg.Session, srv, s.files.service(), s.logf)
	if err != nil {
		s.failed++
		if s.failed >= giveUp {
			return "the worker could not be started: " + err.Error()
		}
		s.logf("support: start the worker: %v (again in %s)", err, s.pol.StartFailed(epoch(now)))
		return ""
	}
	s.pol.Started()
	s.w, s.srv, s.started, s.failed = w, srv, now, 0
	return ""
}

// server answers one worker. Everything it decides on is this service's own: the id, the key's
// fingerprint, the grant key, its own nonces.
func (s *service) server(gen int) *svcpipe.Server {
	id := svcpipe.SupportIdentity{ID: s.cfg.Support, RelayPub: s.cfg.RelayPublic, GrantPub: s.cfg.GrantPublic, Session: s.cfg.Session, Ingest: s.cfg.Ingest}
	copy(id.Seed[:], s.key.Seed())
	p := s.h.Platform(s.cfg.Session, s.cfg.Lang, func() {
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
		P:        pinned{Platform: p, s: s},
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

// unlocked: may the clipboard be used as far as Windows knows: the pinned session has the console and is
// unlocked. The console is asked for here as well, because a helper that runs already is not started again
// (pinned). The log has each change of the lock once; the service's loop says that the console moved.
func (s *service) unlocked() bool {
	if s.h.Console() != s.cfg.Session {
		return false
	}
	word := s.h.SessionLock(s.cfg.Session)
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
// console session, whichever that is: so the console is asked for first. And no clipboard helper starts for a
// person whose screen the technician does not see.
type pinned struct {
	svcpipe.Platform
	s *service
}

func (p pinned) CtrlAltDel() error {
	if p.s.h.Console() != p.s.cfg.Session {
		return errors.New("another Windows session has the console")
	}
	return p.Platform.CtrlAltDel()
}

func (p pinned) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if p.s.h.Console() != p.s.cfg.Session {
		return nil, nil, nil, svcpipe.ErrNoUser
	}
	return p.Platform.StartHelper()
}
