// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The support program's ends (rules_support.go): every end of an upload deletes what is
// unfinished. Two things see to it, and each does it alone:
//
//  1. the part's delete mark (helper.go): Windows removes it when the helper ends, in
//     whatever way;
//  2. here: the service remembers each part from BEFORE it asks for it until its upload
//     is done or a helper has said that the part is gone. The end of a session has it
//     deleted by the helper that is there, and else by one more, started once for this,
//     as the same person. All of it within one limit (Service.EndWait).
//
// Only the name with our suffix is ever deleted, never a finished file. A finished file
// of a folder's copy stays. What could not be confirmed is remembered, and tried again by
// every later end and before the next window's first upload.

const (
	defaultEndWait = 2 * time.Second
	// endAgain: how often a part is tried that an ending helper still holds
	endAgain = 50 * time.Millisecond
	// maxParts: with more parts unconfirmed, nothing more is uploaded
	maxParts = 32
)

// hHasPart: beside wire.go's verbs, in the support program's helper only (doMore): folder,
// name: ok: a part of that name is there; not_found: none.
const hHasPart = 'P'

var errEnded = errors.New("the session ended")

type ends struct {
	// mu: one end at a time, and no new window before it is done
	mu sync.Mutex
	// the rest under Service.mu
	parts []Part
	// doubt: the helpers that were asked for a part and never answered. Such a helper
	// can still make it while it ends, after another one found nothing (settled).
	doubt map[Part][]*fhelper
	shut  bool          // from an end until the next window: nothing is asked and nothing started
	stop  chan struct{} // closed with shut
	// the service of the support session itself ends (Shut, Close)
	done bool          // from then on there is no window
	pipe *servedPipe   // the newest worker's
	acts int           // renames and deletes that were asked for and not answered
	last chan struct{} // closed: one that still runs is not waited for any longer
	idle chan struct{} // closed when acts is 0, made by Close
}

// EndWindow: a window ended (svcpipe's OnSessionEnd). It may come late and beside a new window, which it
// leaves alone: whether the window whose files are open here is still the registered one is asked now.
func (s *Service) EndWindow() {
	defer s.holdEnds()()
	v, ok := s.View()
	s.mu.Lock()
	live := ok && !s.ends.done && v.Session == s.session
	s.mu.Unlock()
	if !live {
		s.endWindow()
	}
}

// pipeWindow: the window a pipe served last, or the one that was still open when it began, under Service.mu.
type pipeWindow struct{ session [16]byte }

func (s *Service) pipeBegins() *servedPipe {
	p := &servedPipe{s: s}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ends.pipe, p.session = p, s.session
	return p
}

// serves: what an older worker's pipe still held does not make the new worker's window its own.
func (p *servedPipe) serves(window [16]byte) {
	if p == nil {
		return
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if p.s.ends.pipe == p {
		p.session = window
	}
}

// end: the pipe is gone, so its window has no files any more, whether that window lives on or not. It may be
// noticed late: another window is the next worker's and is left alone. With no window open there is only what could
// not be deleted before, and that is tried again.
func (p *servedPipe) end() {
	defer p.s.holdEnds()()
	p.s.mu.Lock()
	other := p.s.session != [16]byte{} && p.s.session != p.session
	p.s.mu.Unlock()
	if !other {
		p.s.endWindow()
	}
}

// Shut: the service of the support session ends. At once and without waiting: nothing is asked and
// nothing started any more, in no window. Close does the rest.
func (s *Service) Shut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ends.done = true
	s.shutLocked()
	if s.ends.last == nil {
		s.ends.last = make(chan struct{})
	}
}

func (s *Service) shutLocked() {
	if !s.ends.shut {
		s.ends.shut = true
		if s.ends.stop != nil {
			close(s.ends.stop)
		}
	}
}

// Close: Shut, and then the last deleting end, while a rename or a delete that was handed over before
// gets the time to finish. All of it within most. What still runs then is said to be not known
// (helper_failed after it was handed over), and its process is ended. acted: a rename or a delete ran,
// so its answer has just been written.
func (s *Service) Close(most time.Duration) (acted bool) {
	t := time.NewTimer(most)
	defer t.Stop()
	s.Shut()
	s.mu.Lock()
	acts := make(chan struct{})
	if acted = s.ends.acts > 0; !acted {
		close(acts)
	} else {
		s.ends.idle = acts
	}
	s.mu.Unlock()
	files := make(chan struct{})
	go func() {
		defer close(files)
		s.End(true)
		if len(s.leftovers()) > 0 {
			s.End(true)
		}
	}()
	for files != nil || acts != nil {
		select {
		case <-files:
			files = nil
		case <-acts:
			acts = nil
		case <-t.C:
			s.logf("service: files: the end did not finish within %s", most)
			s.mu.Lock()
			close(s.ends.last)
			s.mu.Unlock()
			return
		}
	}
	return
}

func (s *Service) over() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ends.done
}

// acting: a rename or a delete came. The returned function: its answer is on the way.
func (s *Service) acting() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ends.acts++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ends.acts--; s.ends.acts == 0 && s.ends.idle != nil {
			close(s.ends.idle)
			s.ends.idle = nil
		}
	}
}

func (s *Service) lastCall() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ends.last == nil {
		s.ends.last = make(chan struct{})
	}
	return s.ends.last
}

func (s *Service) holdEnds() func() {
	s.ends.mu.Lock()
	return s.ends.mu.Unlock
}

// newWindowLocked (Service.mu held).
func (s *Service) newWindowLocked() {
	if !s.ends.done {
		s.ends.shut, s.ends.stop = false, make(chan struct{})
	}
}

// oldWindow (holdEnds held): another session is registered than the one whose files are
// open here, and nobody said that it ended.
func (s *Service) oldWindow(next [16]byte) {
	s.mu.Lock()
	old := s.session != next && (s.session != [16]byte{} || s.help != nil) // else only parts are left: sweep's
	s.mu.Unlock()
	if old {
		s.endWindow()
	}
}

// closed: the window ended and there is no new one.
func (s *Service) closed() Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ends.shut {
		return SessionEnded
	}
	return OK
}

// windowOf: the window t was signed for is open, right before t is handed over: starting
// its process or its helper can outlast the end, and a new window may be open by then.
func (s *Service) windowOf(t Transfer) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ends.shut || s.session != t.Session {
		return SessionEnded
	}
	return OK
}

// noWindow: the word when no window is registered, or the service ends. The right was not taken away, so it is
// never no_right: that one is for a window that lives.
const noWindow = SessionEnded

// wordOf: r is the answer to a copy's request or a listing of v's window. The end of a window forgets its copies
// and ends its helper, so what a request says that ran beside it (not_active, helper_failed) is about the end.
func (s *Service) wordOf(v SessionView, r Result) Result {
	if r != NotActive && r != HelperFailed {
		return r
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ends.shut || s.session != v.Session {
		return SessionEnded
	}
	return r
}

func (s *Service) endLimit() time.Duration {
	if s.EndWait > 0 {
		return s.EndWait
	}
	return defaultEndWait
}

// endWindow (holdEnds held): see above.
func (s *Service) endWindow() {
	began, limit := time.Now(), s.endLimit()
	by := began.Add(limit)
	s.mu.Lock()
	if s.session == [16]byte{} && s.help == nil && len(s.ends.parts) == 0 {
		s.mu.Unlock()
		return // ended already with nothing left, or never begun
	}
	s.shutLocked()
	s.up, s.down = nil, nil
	s.mu.Unlock()

	mine := s.lockHelper(limit / 4)
	if !mine {
		s.dropHelperNow("the session ended while a request was still waiting for it")
		mine = s.lockHelper(until(by))
	}
	s.mu.Lock()
	h, left := s.help, append([]Part{}, s.ends.parts...)
	s.mu.Unlock()
	all := len(left)
	if mine {
		if h != nil && all > 0 {
			left = s.clear(h, left, began.Add(limit/2))
		}
		if len(left) > 0 {
			if h != nil {
				h.kill()
			}
			if more := s.oneMore(by); more != nil {
				left = s.clear(more, left, by)
				more.kill()
			}
		}
		s.unlockHelper()
	}
	if len(left) > 0 {
		s.logf("service: files: %d unfinished file(s) not confirmed deleted when the session ended", len(left))
	}
	s.mu.Lock()
	s.ends.parts = left
	for p := range s.ends.doubt {
		if !slices.Contains(left, p) {
			delete(s.ends.doubt, p)
		}
	}
	s.Counts.EndDeleted += uint64(all - len(left))
	s.mu.Unlock()
	s.forgetSession()
}

// until: what is left up to by, and never 0 (lockHelper's "for ever").
func until(by time.Time) time.Duration { return max(time.Until(by), time.Millisecond) }

// clear: the helper h closes and deletes what it has open, and says of each part that it
// is gone. The answer is what is left at the time by. A part that another helper of ours
// still holds goes with that one, so those are asked again.
func (s *Service) clear(h *fhelper, parts []Part, by time.Time) []Part {
	ask := func(op byte, payload []byte) Result {
		each := until(by) / 2 // to read it, and to answer
		r, _ := s.exchange(h, op, payload, 0, each, each)
		return r
	}
	ask(HAbort, []byte{Up, AbortDelete})
	for {
		var left []Part
		again := false
		for _, p := range parts {
			r := ask(HClean, cleanRequest(p))
			gone, dying := s.settled(p, r)
			if !gone {
				left = append(left, p)
			}
			again = again || dying || r == Denied || r == InUse
		}
		parts = left
		if !again || time.Until(by) < endAgain {
			return parts
		}
		time.Sleep(endAgain)
	}
}

// settled: r, a helper's word for the part p, means that p is gone and stays so. Nothing
// else than ok and not_found does, and those do not while a helper that never answered for p
// may still be inside its making (dying: that one is known to be there, and asking again
// helps). Of a helper nobody can say this of, not_found is not believed, and ok is: that was
// its part.
func (s *Service) settled(p Part, r Result) (gone, dying bool) {
	if r != OK && r != NotFound {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gone = true
	for _, h := range s.ends.doubt[p] {
		g, ok := h.out.(Goner)
		switch {
		case ok && g.Gone():
		case ok:
			gone, dying = false, true
		case r == NotFound:
			gone = false
		}
	}
	return gone, dying
}

// Goner: what StartHelper returns to read from can say that the helper's process is gone
// with everything it was doing (not only that it was told to end).
type Goner interface{ Gone() bool }

func cleanRequest(p Part) []byte { return appendStr(appendStr(nil, p.Folder), p.Name) }

// oneMore: a helper for the end alone, outside the count of a session's starts; nil when
// there is none in time, or when the person at the console is another.
func (s *Service) oneMore(by time.Time) *fhelper {
	stop := make(chan struct{})
	t := time.AfterFunc(until(by), func() { close(stop) })
	defer t.Stop()
	out, in, end, err := s.launchUntil(stop)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	s.Counts.HelperStarts++
	s.mu.Unlock()
	return s.watch(out, in, end)
}

// launch: StartHelper, which has no limit of its own, given up when the session ends.
func (s *Service) launch() (io.ReadCloser, io.WriteCloser, func(), error) {
	s.mu.Lock()
	stop := s.ends.stop
	s.mu.Unlock()
	return s.launchUntil(stop)
}

func (s *Service) launchUntil(stop <-chan struct{}) (io.ReadCloser, io.WriteCloser, func(), error) {
	type started struct {
		out io.ReadCloser
		in  io.WriteCloser
		end func()
		err error
	}
	got, given := make(chan started), make(chan struct{})
	go func() {
		var n started
		switch s.sameUser() {
		case OK:
			n.out, n.in, n.end, n.err = s.StartHelper()
		case NoUser:
			n.err = ErrNoUser
		default:
			n.err = ErrOtherUser
		}
		select {
		case got <- n:
		case <-given: // too late: nobody waits for it
			if n.err == nil {
				n.end()
				n.in.Close()
				n.out.Close()
			}
		}
	}()
	select {
	case n := <-got:
		return n.out, n.in, n.end, n.err
	case <-stop:
		close(given)
		return nil, nil, nil, errEnded
	}
}

// boundTo: the person comes from outside, with the service (Service.Person), and stays
// for as long as it lives, whatever window it is. None given: nobody is that person.
func (s *Service) boundTo(string) string { return s.Person }

// personNow: before each transfer and each listing, not only when a helper starts. Is
// somebody else at the console, then the helper that runs is ended.
func (s *Service) personNow() Result {
	r := s.sameUser()
	if r != SessionEnded {
		return r
	}
	s.helperDoExisting(HAbort, []byte{Up, AbortDelete})
	for _, p := range s.leftovers() {
		if r := s.helperDoExisting(HClean, cleanRequest(p)); s.sure(p, r) {
			s.forget(p)
		}
	}
	s.dropHelperNow("somebody else is signed in")
	return SessionEnded
}

// personStays: the person is compared for each block and before a file gets its name too.
// Somebody else, nobody, or nobody knows: a ends here, and an upload's part goes.
func (s *Service) personStays(a *active) Result {
	r := s.personNow()
	if r != OK {
		s.drop(a)
		s.helperDoExisting(HAbort, []byte{a.t.Dir, AbortDelete}) // of a download it only closes the file
	}
	return r
}

// testsNameNobody: the tests this program shares with a managed PC make a Service with
// neither Person nor User. Nothing but this package's tests sets it.
var testsNameNobody atomic.Bool

// named: a Service that was not told whose files they are, or cannot ask who is there,
// serves nobody.
func (s *Service) named() Result {
	if s.Person != "" && s.User != nil || s.Person == "" && s.User == nil && testsNameNobody.Load() {
		return OK
	}
	return HelperFailed
}

// opening: r: what stops the upload already here. look goes right before an upload is asked for, when the helper is there and
// free: the window is still the one of the request, and the part is remembered from here
// on. opened: what the helper said; a word that is not ok means that it left no part,
// only helper_failed says nothing. A part that was there before is not ours, so it is asked
// for first, and then not remembered: a helper that dies over the upload would have it
// deleted. (The upload is refused then, part_exists; should the part go in between, ours is
// remembered once it is open.)
func (s *Service) opening(v SessionView, t Transfer) (look func() Result, opened func(Result), r Result) {
	p, added, theirs := Part{Folder: t.Folder, Name: t.Name}, false, false
	var asked *fhelper
	if t.Dir == Up {
		switch r, _ := s.helperDoFor(hHasPart, cleanRequest(p), 0, s.slowWait()); r {
		case OK:
			theirs = true
		case HelperFailed, SessionEnded, NoUser:
			return nil, nil, r
		}
	}
	return func() Result {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.ends.shut || s.session != v.Session {
				return SessionEnded
			}
			if t.Dir != Up || theirs {
				return OK
			}
			known := false
			for _, q := range s.ends.parts {
				known = known || q == p
			}
			if !known {
				if len(s.ends.parts) >= maxParts {
					return HelperFailed
				}
				s.ends.parts, added = append(s.ends.parts, p), true
			}
			if s.ends.doubt == nil {
				s.ends.doubt = map[Part][]*fhelper{}
			}
			asked = s.help // until it answers
			s.ends.doubt[p] = append(s.ends.doubt[p], asked)
			return OK
		}, func(r Result) {
			if asked != nil && r != HelperFailed {
				s.answered(p, asked)
			}
			if added && r != OK && r != HelperFailed {
				s.forget(p)
			}
			if theirs && r == OK {
				s.mu.Lock()
				s.ends.parts = append(s.ends.parts, p)
				s.mu.Unlock()
			}
		}, OK
}

// still: a is still the transfer that runs (an end may have come before the helper was free).
func (s *Service) still(a *active) func() Result {
	return func() Result {
		if s.get(a.t.Dir, a.t.ID) != a {
			return SessionEnded
		}
		return OK
	}
}

// givenUp: an upload that cannot go on: the helper, if it is there, lets go of its part and
// deletes it. It stays remembered until somebody has looked (sweep, endWindow).
func (s *Service) givenUp(a *active) {
	if a.t.Dir == Up {
		s.helperDoExisting(HAbort, []byte{Up, AbortDelete})
	}
}

// finished: the upload is done and has its name.
// A helper of an earlier try for the same name may still make one, so then it is remembered.
func (s *Service) finished(a *active) {
	if p := (Part{Folder: a.t.Folder, Name: a.t.Name}); s.sure(p, OK) {
		s.forget(p)
	}
}

// answered: h said what became of the part p.
func (s *Service) answered(p Part, h *fhelper) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var left []*fhelper
	for _, q := range s.ends.doubt[p] {
		if q != h {
			left = append(left, q)
		}
	}
	if s.ends.doubt[p] = left; left == nil {
		delete(s.ends.doubt, p)
	}
}

// sweep: before an upload: the parts of earlier ones are looked for, and deleted if they
// are there.
func (s *Service) sweep() {
	for _, p := range s.leftovers() {
		if r, _ := s.helperDoFor(HClean, cleanRequest(p), 0, s.wait()); s.sure(p, r) {
			s.forget(p)
		}
	}
}

func (s *Service) sure(p Part, r Result) bool { gone, _ := s.settled(p, r); return gone }

func (s *Service) leftovers() []Part {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Part{}, s.ends.parts...)
}

func (s *Service) forget(p Part) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var left []Part
	for _, q := range s.ends.parts {
		if q != p {
			left = append(left, q)
		}
	}
	s.ends.parts = left
	delete(s.ends.doubt, p)
}
