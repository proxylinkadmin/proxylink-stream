// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// The service's half of a paste. Its uploads are ordinary signed transfers and pass the ordinary
// gate. What came whole is remembered here by session and paste, and SetClipboard, which svcpipe calls for the sealed
// key message, puts exactly that on the clipboard: the worker says a paste's number and count, never a name.
//
// The record is the SESSION's and outlives the Files of it: with several people Files go to somebody else as soon as
// the paste is ready, and that must not take it off the clipboard. EndPastes ends it.

const (
	// DefaultPasteKeep: a program may still be copying out of the folder.
	DefaultPasteKeep = 10 * time.Minute
	// PasteWait: the most SetClipboard may take: a turn at the helper, and to unpack the largest picture.
	PasteWait     = pasteTurnWait + pastePutWait
	pasteTurnWait = 5 * time.Second
	pastePutWait  = 15 * time.Second
	// pasteNames: how much of the names goes to the helper in one piece.
	pasteNames = 32 << 10
)

type pastes struct {
	mu sync.Mutex
	of map[[16]byte]*sessionPastes
}

type sessionPastes struct {
	mu    sync.Mutex
	user  string // the Windows user whose folder holds them
	ended bool
	set   *paste // what was last put on the clipboard
	by    map[uint32]*paste
}

type paste struct {
	n     uint32
	what  byte
	mark  [16]byte
	items []pasteItem // those that came whole
	stale bool        // its folder is about to go
}

func isPaste(t Transfer) bool {
	_, _, ok := ClipFolder(t.Folder)
	return ok
}

// pasteAllowed: a paste needs the clipboard's right beside that of files, and is not a guest's.
func pasteAllowed(t Transfer, r grant.Rights) Result {
	if isPaste(t) && (!r.Has(grant.ClipToPC) || r.Has(grant.Guest)) {
		return NoRight
	}
	return OK
}

func pasteOpen(t Transfer, n uint32, what byte) []byte {
	b := binary.BigEndian.AppendUint32(append([]byte{}, t.Session[:]...), n)
	return appendItem(append(b, what), pasteItem{t.Name, t.Size})
}

// pasteBegan: the helper opened an upload of a paste, for user. first: of this session.
func (s *Service) pasteBegan(t Transfer, user string) (first bool) {
	what, n, ok := ClipFolder(t.Folder)
	if !ok {
		return false
	}
	s.pastes.mu.Lock()
	defer s.pastes.mu.Unlock()
	if s.pastes.of == nil {
		s.pastes.of = map[[16]byte]*sessionPastes{}
	}
	sp := s.pastes.of[t.Session]
	if first = sp == nil; first {
		sp = &sessionPastes{user: user, by: map[uint32]*paste{}}
		s.pastes.of[t.Session] = sp
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.by[n] == nil {
		p := &paste{n: n, what: what}
		if _, err := rand.Read(p.mark[:]); err != nil {
			panic(err)
		}
		sp.by[n] = p
	}
	return first
}

// pasteCame: one upload of a paste is whole.
func (s *Service) pasteCame(t Transfer) {
	what, n, ok := ClipFolder(t.Folder)
	if !ok {
		return
	}
	if sp := s.pastesOf(t.Session); sp != nil {
		sp.mu.Lock()
		defer sp.mu.Unlock()
		if p := sp.by[n]; p != nil && p.what == what {
			p.items = append(p.items, pasteItem{t.Name, t.Size})
		}
	}
}

func (s *Service) pastesOf(session [16]byte) *sessionPastes {
	s.pastes.mu.Lock()
	defer s.pastes.mu.Unlock()
	return s.pastes.of[session]
}

func (s *Service) pasteKeep() time.Duration {
	if s.PasteKeep > 0 {
		return s.PasteKeep
	}
	return DefaultPasteKeep
}

// SetClipboard puts paste n of a session on the clipboard of the user it was uploaded for. count: how many the page
// saw arrive; another number is not_found, so what is pasted is what the technician was told. svcpipe has checked the
// rights; the desktop and the hold were looked at when the key message came (input/apply.go), up to PasteWait ago, so the
// helper looks at the desktop once more, right before it opens the clipboard (locked), and the worker says secure_desktop when
// a hold began meanwhile. not_found: the PC does not have it (any more): send it again.
func (s *Service) SetClipboard(session [16]byte, what byte, n, count uint32) Result {
	sp := s.pastesOf(session)
	if sp == nil {
		return NotFound
	}
	sp.mu.Lock() // to the end: EndPastes empties the clipboard after this, never before
	defer sp.mu.Unlock()
	p := sp.by[n]
	if sp.ended || p == nil || p.stale || p.what != what || count == 0 || int(count) != len(p.items) {
		return NotFound
	}
	if r := s.pasteUser(sp.user); r != OK {
		return r
	}
	began := time.Now()
	put, ok := s.Sweep.putting(pasteTurnWait)
	if !ok {
		return Busy
	}
	defer put()
	if !s.lockHelper(max(pasteTurnWait-time.Since(began), time.Millisecond)) {
		return Busy
	}
	defer s.unlockHelper()
	h, r := s.ensureHelper()
	if h == nil {
		return r
	}
	s.mu.Lock()
	other := s.user != sp.user
	s.mu.Unlock()
	if other {
		return NotFound // this helper is another user's
	}
	if what == ClipFiles {
		if r := s.tellNames(h, p.items); r != OK {
			return r
		}
	}
	b := binary.BigEndian.AppendUint32(append([]byte{}, session[:]...), n)
	b = append(binary.BigEndian.AppendUint32(append(b, what), count), p.mark[:]...)
	marks := [][16]byte{p.mark}
	if sp.set != nil {
		marks = append(marks, sp.set.mark) // it stays there when this one is refused
	}
	s.Sweep.marks(session, marks...)
	if r, _ = s.exchange(h, HClipPut, b, 0, s.wait(), pastePutWait); r != OK {
		return r
	}
	s.Sweep.marks(session, p.mark)
	sp.set = p
	for _, old := range sp.by {
		if old != p && !old.stale {
			old.stale = true
			s.later(sp, session, old.n)
		}
	}
	return OK
}

// pasteUser: user is the one at the console now.
func (s *Service) pasteUser(user string) Result {
	if s.User == nil {
		return OK
	}
	switch u, err := s.User(); {
	case errors.Is(err, ErrNoUser) || err == nil && u == "":
		return NoUser
	case err != nil:
		return HelperFailed
	case u != user:
		return NotFound
	}
	return OK
}

func (s *Service) tellNames(h *fhelper, items []pasteItem) Result {
	for at := 0; at < len(items); {
		var b []byte
		from := at
		for ; at < len(items) && at-from < 1<<15 && len(b) < pasteNames; at++ {
			b = appendItem(b, items[at])
		}
		head := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32(nil, uint32(from)), uint16(at-from))
		if r, _ := s.exchange(h, HClipNames, append(head, b...), 0, s.wait(), s.wait()); r != OK {
			return r
		}
	}
	return OK
}

// EndPastes: the session is over (the person left, the grant ended, the worker died), not only its Files. What is still
// ours goes off the clipboard at once, and the folder after PasteKeep. It does not wait for either. What cannot be done then
// (another user is at the console, a program holds it) is the Sweeper's.
func (s *Service) EndPastes(session [16]byte) {
	s.pastes.mu.Lock()
	sp := s.pastes.of[session]
	delete(s.pastes.of, session)
	s.pastes.mu.Unlock()
	if sp == nil {
		return
	}
	go func() {
		sp.mu.Lock()
		sp.ended = true
		set := sp.set
		sp.mu.Unlock()
		s.Sweep.marks(session)
		if set != nil && s.once(sp.user, HClipEmpty, func() []byte { return set.mark[:] }) != OK {
			s.Sweep.Soon()
		}
		s.later(sp, session, 0)
		s.dropIdleHelper()
	}()
}

// dropIdleHelper: SetClipboard can start the helper while nobody has Files; then nobody's End ends it.
func (s *Service) dropIdleHelper() {
	if !s.lockHelper(s.wait()) {
		return // somebody is using it
	}
	defer s.unlockHelper()
	s.mu.Lock()
	h := s.help
	if s.session != ([16]byte{}) {
		h = nil
	} else {
		s.help = nil
	}
	s.mu.Unlock()
	if h != nil {
		h.kill()
	}
}

// later: the folder of paste n (0: of the session) goes after PasteKeep. What cannot be deleted then goes with the
// Sweeper, which also comes for all of it when this timer is lost with the service.
func (s *Service) later(sp *sessionPastes, session [16]byte, n uint32) {
	time.AfterFunc(s.pasteKeep(), func() {
		r := s.once(sp.user, HClipClean, func() []byte { return binary.BigEndian.AppendUint32(append([]byte{}, session[:]...), n) })
		if n == 0 {
			s.Sweep.release(session)
			if r != OK {
				s.Sweep.Soon()
			}
		}
	})
}

// once: one request to a helper of its own, so that nobody's transfer waits for it or ends with it. Only for user:
// when somebody else is at the console there is nothing of ours to reach (not_found). payload: asked for when the helper is
// there.
func (s *Service) once(user string, op byte, payload func() []byte) Result {
	if r := s.pasteUser(user); r != OK {
		return r
	}
	out, in, end, err := s.StartHelper()
	if err != nil {
		if errors.Is(err, ErrNoUser) {
			return NoUser
		}
		s.logf("service: files helper for a paste: %v", err)
		return HelperFailed
	}
	h := s.watch(out, in, end)
	defer h.kill()
	r, _ := s.askOne(h, op, payload, 0, pastePutWait)
	return r
}

// askOne: one request to a helper that is nobody else's, and its answer of at most budget bytes, all within most. The
// body is copied, never read.
func (s *Service) askOne(h *fhelper, op byte, payload func() []byte, budget int, most time.Duration) (Result, []byte) {
	id := newID()
	werr := make(chan error, 1)
	go func() { werr <- writePipe(h.in, op, append(binary.BigEndian.AppendUint32(nil, id), payload()...)) }()
	late := time.NewTimer(most)
	defer late.Stop()
	for {
		select {
		case err := <-werr:
			if err != nil {
				return HelperFailed, nil
			}
			werr = nil
		case f := <-h.frames:
			if f.typ != TAnswer || len(f.p) < 5 || binary.BigEndian.Uint32(f.p) != id {
				return HelperFailed, nil
			}
			r, body := Result(f.p[4]), f.p[5:]
			if !r.Valid() || len(body) > budget || r != OK && len(body) != 0 {
				return HelperFailed, nil
			}
			if r != OK && r != NotFound && (op != HClipSweep || r != Busy) { // busy: a look that comes again
				s.logf("service: a files helper of its own: %c: %s", op, r)
			}
			return r, body
		case <-h.dead:
			return HelperFailed, nil
		case <-late.C:
			s.logf("service: a files helper of its own: %c: no answer in time", op)
			return HelperFailed, nil
		}
	}
}
