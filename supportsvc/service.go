// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
)

// Host is Windows, or a test. The order Run calls it in is part of the contract: ReadConfig,
// OpenParent, and only when both fit anything that writes or starts something.
type Host interface {
	// Now: the wall clock, and a clock that counts sleep and never goes backwards.
	Now() (wall time.Time, mono time.Duration)
	ReadConfig() ([]byte, error)
	OpenParent(pid uint32) (Parent, error)
	// OpenLog: service.log in the own folder. Called once, after the parent was checked.
	OpenLog() func(string, ...any)
	// Service: is a service of this name registered, and in which state. "Not registered" must have been
	// said by Windows; everything else it answers is an error.
	Service(name string) (state string, registered bool, err error)
	WritePub(b []byte) error
	Console() uint32 // the session that has the console now, NoSession = none
	// Platform: the notice and Ctrl+Alt+Del for one worker. personEnd: End session was pressed.
	// noticeLost: the notice is gone while the technician's window is open, and stays gone.
	Platform(session uint32, lang string, personEnd, noticeLost func(), logf func(string, ...any)) svcpipe.Platform
	// StartWorker starts the worker in that session and serves its pipe with srv until it is gone.
	StartWorker(session uint32, srv *svcpipe.Server, logf func(string, ...any)) (Worker, error)
}

// Parent is the process that started us, through ONE handle that is kept.
type Parent interface {
	Facts() (Facts, error)
	Gone() bool
	Done() <-chan struct{} // closed when it ended
	Close()
}

// Worker is one running worker. Kill ends it by force and does not wait; service.endWorker is the one
// caller. Done gives its exit code once.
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
	giveUp    = 3 // workers in a row that ended soon after their start, or could not be started
)

// Run is the whole life of the service. stop: the service manager asked. moved: Windows said that the
// console changed; it only makes the next look come sooner. Returns the exit code.
func Run(h Host, stop, moved <-chan struct{}) uint32 {
	s, err := begin(h)
	if err != nil {
		if s != nil {
			s.logf("support: refused: %v", err)
			s.close()
		}
		return ExitRefused
	}
	defer s.close()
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
	lost    int // the worker (its gen) whose notice is gone for good; 0 = none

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
		err = errors.New("parent: it ended")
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

func (s *service) close() {
	if s.w != nil {
		s.endWorker()
	}
	s.parent.Close()
	clear(s.key)
}

// endWorker ends the worker by force. First it lets go of what the technician holds down: Windows would
// keep that key or button down for the person at the PC. While another Windows session has the console it
// is not asked: nothing at all is sent to Windows then. It only says to our server that the window ended.
func (s *service) endWorker() {
	if s.h.Console() == s.cfg.Session {
		if !s.srv.LetGo(letGoWait) {
			s.logf("support: the worker did not say within %s that it let go of the keys: ended all the same", letGoWait)
		}
	} else if s.srv.Leave() {
		select {
		case <-s.w.Done():
		case <-time.After(leaveWait):
		}
	}
	s.w.Kill()
	s.w = nil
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
	w, err := s.h.StartWorker(s.cfg.Session, srv, s.logf)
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
	return &svcpipe.Server{
		P:        pinned{Platform: p, s: s},
		GrantPub: append(ed25519.PublicKey(nil), s.cfg.GrantPublic[:]...),
		Device:   streamer.SupportDeviceID(s.cfg.Support),
		Logf:     s.logf,
		Support: &svcpipe.Support{ID: s.cfg.Support, KeySHA: plsg.KeySHA(s.key.Public().(ed25519.PublicKey)), Identity: id,
			Link:    func(word byte) { s.said(gen, word) },
			Refused: func(why string) { s.refuse(why) }},
		Health: func() (int, int, int) {
			_, now := s.h.Now()
			quick, healthy := s.board.Answer(epoch(now))
			return quick, healthy, s.board.HungInARow()
		},
		Proved: s.board.Proved,
	}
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
// console session, whichever that is: so the console is asked for first.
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
