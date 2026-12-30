// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"io"
	"sync"
	"time"
)

// Sweeper: nothing of a paste is left on a PC, whatever became of the worker, the session or the service that brought it
// There is ONE for the whole service: it knows the pastes that are somebody's now, over
// every worker; what else lies in the pastes' folder or on the clipboard with our mark is nobody's, and goes.
//
// SYSTEM deletes nothing in a user's folder: each look is a files helper of its own, as the signed-in user (HClipSweep).
//
//	when                                             what goes
//	a user is signed in, at the console or not       the clipboard at once; a folder once it is PasteKeep old, because a
//	(the service started, they signed in)            program may still be copying out of it: it looks again after that
//	a files helper started, a clean up failed        the same
//	the service stops (Finish)                       everything, at once
//
// A user who is signed out has no process of ours: theirs goes when they sign in again, or with an uninstall (EraseLeft).
type Sweeper struct {
	// Start and User: of the Windows session sid, as Service.StartHelper and Service.User.
	Start func(sid uint32) (io.ReadCloser, io.WriteCloser, func(), error)
	User  func(sid uint32) (string, error)
	Logf  func(string, ...any)
	// Signed: the Windows sessions somebody may be signed in to, also one that was switched away. nil: only the console's.
	Signed func() []uint32
	Keep   time.Duration // 0 = DefaultPasteKeep

	mu   sync.Mutex
	live map[[16]byte][][16]byte // the sessions whose pastes are kept, and the marks of theirs that may be on a clipboard
	at   map[uint32]*sweepTurn
	over bool
	seen time.Time // when Signed was asked last

	once sync.Once
	sem  chan struct{} // a look and a put on the clipboard, one at a time: a look must know the mark of every put
}

type sweepTurn struct {
	user    string
	due     time.Time // zero: nothing to do
	running bool
	tries   int
}

const (
	// sweepSoon: when the clipboard could not be looked at. It doubles up to PasteKeep.
	sweepSoon = 30 * time.Second
	// sweepTries: looks in a row that left something (a program holds a file, the user put a folder there); after them it
	// looks once in sweepSlow, for as long as something is there.
	sweepTries = 8
	sweepSlow  = time.Hour
	// signedEvery: how often Look asks who else is signed in.
	signedEvery = 30 * time.Second
	// FinishWait: what the end of the service may take for it.
	FinishWait = 5 * time.Second
	// finishAtOnce: helpers at the end of the service, of a server with many people signed in.
	finishAtOnce = 8
	// most of each that one request holds; far more than there are people on a PC
	sweepMost = 512
)

func (s *Sweeper) keep() time.Duration {
	if s.Keep > 0 {
		return s.Keep
	}
	return DefaultPasteKeep
}

// hold: a paste of session begins. Said BEFORE anything of it is made.
func (s *Sweeper) hold(session [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		s.live = map[[16]byte][][16]byte{}
	}
	if _, ok := s.live[session]; !ok {
		s.live[session] = nil
	}
}

// marks: those of session that may be on the clipboard now.
func (s *Sweeper) marks(session [16]byte, marks ...[16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.live[session]; ok {
		s.live[session] = marks
	}
}

// release: nothing of session is anybody's any more.
func (s *Sweeper) release(session [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live, session)
}

// putting: the clipboard is the caller's to set until done. false: a look took longer than d.
func (s *Sweeper) putting(d time.Duration) (done func(), ok bool) {
	if s == nil {
		return func() {}, true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case s.turns() <- struct{}{}:
		return func() { <-s.sem }, true
	case <-t.C:
		return nil, false
	}
}

func (s *Sweeper) turns() chan struct{} {
	s.once.Do(func() { s.sem = make(chan struct{}, 1) })
	return s.sem
}

// Soon: there may be something to clean up: every user we know is looked at with the next Look.
func (s *Sweeper) Soon() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.at {
		t.due, t.tries = time.Now(), 0
	}
}

// Look: the service's loop, every two seconds; console: the Windows session that has the screen. It does not wait.
func (s *Sweeper) Look(now time.Time, console uint32) {
	s.mu.Lock()
	all := s.Signed != nil && (s.seen.IsZero() || now.Sub(s.seen) >= signedEvery)
	if all {
		s.seen = now
	}
	s.mu.Unlock()
	here := s.signedIn(console, all)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return
	}
	if s.at == nil {
		s.at = map[uint32]*sweepTurn{}
	}
	for sid, user := range here {
		if t := s.at[sid]; t == nil || t.user != user {
			s.at[sid] = &sweepTurn{user: user, due: now}
		}
	}
	for sid, t := range s.at { // signed out
		if all && here[sid] == "" && !t.running {
			delete(s.at, sid)
		}
	}
	busy := false
	for _, t := range s.at {
		busy = busy || t.running
	}
	start := func(sid uint32, t *sweepTurn) {
		if t != nil && !t.running && !t.due.IsZero() && !now.Before(t.due) {
			t.running, t.due, busy = true, time.Time{}, true
			go s.turn(sid, t, now)
		}
	}
	start(console, s.at[console])
	for sid, t := range s.at {
		if busy {
			break // the others one at a time: a paste waits for the looks that began (putting)
		}
		start(sid, t)
	}
}

// signedIn: who is signed in to the console's session, and with all to every other one.
func (s *Sweeper) signedIn(console uint32, all bool) map[uint32]string {
	sids := []uint32{console}
	if all && s.Signed != nil {
		sids = append(sids, s.Signed()...)
	}
	here := map[uint32]string{}
	for _, sid := range sids {
		if user, err := s.User(sid); err == nil && user != "" {
			here[sid] = user
		}
	}
	return here
}

func (s *Sweeper) turn(sid uint32, t *sweepTurn, now time.Time) {
	s.turns() <- struct{}{}
	r := s.sweep(sid, t.user, false)
	<-s.sem
	s.mu.Lock()
	defer s.mu.Unlock()
	t.running = false
	again := s.keep()
	switch r {
	case OK:
		t.tries = 0
		return
	case NoUser, NotFound: // signed out, or another user: seen again when they are at the console
		if s.at[sid] == t {
			delete(s.at, sid)
		}
		return
	case Busy: // something is too young, or a program has it open
	default:
		again = min(again, sweepSoon<<min(t.tries, 10))
	}
	if t.tries++; t.tries >= sweepTries {
		again = max(s.keep(), sweepSlow)
	}
	if t.due.IsZero() {
		t.due = now.Add(again)
	}
}

// sweep: one look as user. OK: nothing of ours is left; Busy: something is.
func (s *Sweeper) sweep(sid uint32, user string, all bool) Result {
	one := &Service{Logf: s.Logf, User: func() (string, error) { return s.User(sid) },
		StartHelper: func() (io.ReadCloser, io.WriteCloser, func(), error) { return s.Start(sid) }}
	return one.once(user, HClipSweep, func() []byte { return s.request(all) })
}

func (s *Sweeper) request(all bool) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sessions, marks []byte
	ns, nm := 0, 0
	for session, ms := range s.live {
		if all || ns == sweepMost {
			break
		}
		sessions, ns = append(sessions, session[:]...), ns+1
		for _, m := range ms {
			if nm < sweepMost {
				marks, nm = append(marks, m[:]...), nm+1
			}
		}
	}
	keep := uint32(s.keep() / time.Millisecond)
	if all {
		keep = 0
	}
	b := binary.BigEndian.AppendUint32(nil, keep)
	b = append(binary.BigEndian.AppendUint16(b, uint16(ns)), sessions...)
	return append(binary.BigEndian.AppendUint16(b, uint16(nm)), marks...)
}

// Know: everybody who is signed in, for a Finish without a Look. It says how many.
func (s *Sweeper) Know(console uint32) int {
	here := s.signedIn(console, true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = map[uint32]*sweepTurn{}
	for sid, user := range here {
		s.at[sid] = &sweepTurn{user: user}
	}
	return len(here)
}

// Finish: the service ends (a stop, an update, an uninstall, Windows going down): whatever is ours goes now, for every user
// we know who is still signed in. It takes at most most, and says whether all of it is gone.
func (s *Sweeper) Finish(most time.Duration) bool {
	for _, r := range s.FinishEach(most) {
		if r != OK {
			return false
		}
	}
	return true
}

// FinishEach is Finish, with the last word about each Windows session; HelperFailed also for one that never answered.
func (s *Sweeper) FinishEach(most time.Duration) map[uint32]Result {
	end := time.Now().Add(most)
	s.mu.Lock()
	s.over, s.live = true, nil
	all := map[uint32]string{}
	for sid, t := range s.at {
		all[sid] = t.user
	}
	s.mu.Unlock()
	type word struct {
		sid uint32
		r   Result
	}
	words, said := make(chan word, len(all)), map[uint32]Result{}
	few := make(chan struct{}, finishAtOnce)
	for sid, user := range all {
		said[sid] = HelperFailed
		go func(sid uint32, user string) {
			for {
				few <- struct{}{}
				r := s.sweep(sid, user, true)
				<-few
				// a helper of the worker that was just ended may still hold a file
				if r == OK || r == NoUser || r == NotFound || time.Until(end) < 300*time.Millisecond {
					words <- word{sid, r}
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
		}(sid, user)
	}
	late := time.After(time.Until(end))
	for range all {
		select {
		case w := <-words:
			said[w.sid] = w.r
		case <-late:
			return said
		}
	}
	return said
}

// ClipboardSeen: does r, the last word of a look, say that nothing of ours is on that user's clipboard? The clipboard comes
// first in a look, so a word about the folder says it too.
func ClipboardSeen(r Result) bool {
	switch r {
	case OK, Busy, NoUser, NotFound, FolderIsALink, NotAFolder, ExistsUnderAnotherName, NetworkPath:
		return true // without a user there is no clipboard
	}
	return false
}
