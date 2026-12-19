// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// Service is the SERVICE's side of files for ONE worker (session 0,
// LocalSystem, no network parser). It is the gate ("never the
// helper"; as for input, the service is the worker's trust level and has
// no network code): every rule that decides lives here, and the worker checks
// the same rules first. The helper, which runs with the user's token, gets
// only (request id, verb, folder, name, offset, size) and only after the
// transfer's signature verified over exactly those bytes.
//
// From the helper the service takes ONLY the answer to the one request it has
// outstanding, within that request's byte budget, and copies the body
// without reading it (the copy-only test reads this file). A frame
// nobody asked for, another id, a result byte outside the list, bytes past the
// budget, a request not read in time or an answer not given in time: the
// helper is ended, the transfer fails `helper_failed`, the session goes on
// (a quarantined helper costs the transfer, never the picture). The
// helper is started on the first files request of a session and at most once
// more (never in a loop).
type Service struct {
	GrantPub ed25519.PublicKey
	Device   string
	// View: the session the SERVICE registered from a grant it verified itself
	// (svcpipe.Server.View). ok=false: none.
	View func() (v SessionView, ok bool)
	// StartHelper starts the files helper with the console user's token:
	// its stdout, stdin and a function that ends it. ErrNoUser when nobody is
	// signed in.
	StartHelper func() (io.ReadCloser, io.WriteCloser, func(), error)
	HelperWait  time.Duration // 0 = 5 s
	Logf        func(string, ...any)

	mu      sync.Mutex
	session [16]byte
	used    map[uint64]bool // transfer ids seen in this session (one use)
	up      *active
	down    *active
	help    *fhelper
	starts  int
	// kept: the parts this session's drops kept (AbortKeep). A revoke end
	// deletes them too (the files connection can close, and the worker
	// abort as a drop, before the session's revoke reaches either side).
	kept []Part
	hmu  sync.Mutex // one helper request at a time

	Counts struct {
		Refused, Started, Done, HelperStarts, HelperKilled, Lists, Removed, EndDeleted uint64
	}
}

// SessionView: what the service registered.
type SessionView struct {
	Session [16]byte
	Link    uint64
	Rights  grant.Rights
	Live    bool // the grant has not run out (expiry + skew)
}

// ErrNoUser: nobody is signed in at the console (no files then).
var ErrNoUser = errors.New("xfer: nobody is signed in at the console")

type active struct {
	t       Transfer
	next    uint64    // the next byte expected (upload) or to be read (download)
	h       hash.Hash // over the bytes this service passed, from offset 0 only
	resumed bool
}

func (s *Service) wait() time.Duration {
	if s.HelperWait > 0 {
		return s.HelperWait
	}
	return 5 * time.Second
}

func (s *Service) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

// Serve answers the worker's files pipe until it ends.
func (s *Service) Serve(r io.Reader, w io.Writer) error {
	defer s.End(false)
	for {
		typ, p, err := readPipe(r, MaxPipe)
		if err != nil {
			return err
		}
		if len(p) < 4 {
			return ErrPipe
		}
		res, out := s.Handle(typ, p[4:])
		a := append(append(append([]byte{}, p[:4]...), byte(res)), out...)
		if err := writePipe(w, TAnswer, a); err != nil {
			return err
		}
	}
}

// live: the registered session, if it names files and has not run out;
// a change of session forgets every transfer of the old one.
func (s *Service) live() (SessionView, Result) {
	v, ok := s.View()
	if !ok {
		return v, NoRight
	}
	s.mu.Lock()
	if v.Session != s.session {
		s.resetLocked(v.Session)
	}
	s.mu.Unlock()
	if !FilesAllowed(v.Rights) {
		return v, NoRight
	}
	if !v.Live {
		return v, Expired
	}
	return v, OK
}

func (s *Service) resetLocked(sid [16]byte) {
	s.session, s.used, s.up, s.down, s.starts, s.kept = sid, map[uint64]bool{}, nil, nil, 0, nil
	if s.help != nil {
		go s.help.kill()
		s.help = nil
	}
}

// End: the session ended (svcpipe's endSession, or the pipe closed). revoke:
// the end is a revoke (svcpipe saw other rights, or the worker said so on its
// TEnd), and an upload still active here has its part DELETED now, by the
// helper that holds it, before the helper is ended (this does not
// depend on whether the worker's files abort came first). Otherwise the part
// stays (a network drop: the row keeps it for a resume); an upload with
// nothing written is deleted either way. Whatever is left (a helper that
// died, a pipe that broke) is on the server's clean list until the PC confirms
// it gone (AuthorityStandIn.CleanFor).
func (s *Service) End(revoke bool) {
	s.mu.Lock()
	up, kept := s.up, s.kept
	s.up, s.down, s.kept = nil, nil, nil
	s.mu.Unlock()
	if up != nil && (revoke || up.next == 0) {
		if s.helperDoExisting(HAbort, []byte{Up, AbortDelete}) == OK {
			s.mu.Lock()
			s.Counts.EndDeleted++
			s.mu.Unlock()
		}
	}
	if revoke {
		for _, p := range kept {
			if r := s.helperDoExisting(HClean, appendStr(appendStr(nil, p.Folder), p.Name)); r == OK {
				s.mu.Lock()
				s.Counts.EndDeleted++
				s.mu.Unlock()
			}
		}
	}
	s.mu.Lock()
	h := s.help
	s.help, s.up, s.down, s.used, s.starts, s.kept = nil, nil, nil, map[uint64]bool{}, 0, nil
	s.session = [16]byte{}
	s.mu.Unlock()
	if h != nil {
		h.kill()
	}
}

// helperDoExisting: one request to the helper that is running, never
// starting one (End must not start a helper to delete what it never held).
func (s *Service) helperDoExisting(op byte, payload []byte) Result {
	s.mu.Lock()
	running := s.help != nil
	s.mu.Unlock()
	if !running {
		return HelperFailed
	}
	r, _ := s.helperDo(op, payload, 0)
	return r
}

func (s *Service) refuse(r Result) (Result, []byte) {
	s.mu.Lock()
	s.Counts.Refused++
	s.mu.Unlock()
	return r, nil
}

// Handle one worker request (exported for the tests).
func (s *Service) Handle(typ byte, p []byte) (Result, []byte) {
	v, r := s.live()
	if r != OK {
		if typ == TAbort { // stopping is always allowed
			return s.abort(p)
		}
		return s.refuse(r)
	}
	switch typ {
	case TTransfer:
		return s.transfer(v, p)
	case TWrite:
		return s.write(p)
	case TCommit:
		return s.commit(v, p)
	case TRead:
		return s.read(p)
	case TEndDown:
		return s.endDown(p)
	case TAbort:
		return s.abort(p)
	case TList:
		return s.list(p)
	case TClean:
		return s.clean(v, p)
	}
	return s.refuse(BadFrame)
}

func (s *Service) transfer(v SessionView, p []byte) (Result, []byte) {
	t, err := ParseTransfer(s.GrantPub, p)
	if err != nil {
		if errors.Is(err, ErrAuth) {
			return s.refuse(BadAuth)
		}
		return s.refuse(BadFrame)
	}
	if err := t.Check(s.Device, v.Link, v.Session); err != nil {
		if errors.Is(err, ErrNotThis) {
			return s.refuse(NotThis)
		}
		return s.refuse(Fields)
	}
	s.mu.Lock()
	if s.used[t.ID] {
		s.mu.Unlock()
		return s.refuse(Replayed)
	}
	s.used[t.ID] = true // used even when refused below: one try per signature
	slot := &s.up
	if t.Dir == Down {
		slot = &s.down
	}
	if *slot != nil {
		s.mu.Unlock()
		return s.refuse(Busy) // one upload and one download at a time
	}
	s.mu.Unlock()

	var req []byte
	op := byte(HOpen)
	if t.Dir == Up {
		req = appendStr(appendStr(nil, t.Folder), t.Name)
		req = binary.BigEndian.AppendUint64(req, t.Size)
		req = binary.BigEndian.AppendUint64(req, t.Offset)
		req = append(req, b2b(t.Replace))
	} else {
		op = HOpenDown
		req = appendStr(appendStr(nil, t.Folder), t.Name)
		req = binary.BigEndian.AppendUint64(req, t.Size)
	}
	res, _ := s.helperDo(op, req, 0)
	if res != OK {
		return s.refuse(res)
	}
	a := &active{t: t, next: t.Offset, resumed: t.Offset > 0}
	if !a.resumed {
		a.h = sha256.New()
	}
	s.mu.Lock()
	if s.session != v.Session {
		s.mu.Unlock()
		return s.refuse(SessionEnded)
	}
	*slot = a
	s.Counts.Started++
	s.mu.Unlock()
	return OK, nil
}

func (s *Service) get(dir byte, id uint64) *active {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.up
	if dir == Down {
		a = s.down
	}
	if a == nil || a.t.ID != id {
		return nil
	}
	return a
}

func (s *Service) drop(a *active) {
	s.mu.Lock()
	if s.up == a {
		s.up = nil
	}
	if s.down == a {
		s.down = nil
	}
	s.mu.Unlock()
}

// write: the next bytes of the active upload, in order, never past its
// declared size; hashed here as they pass (from offset 0 only).
func (s *Service) write(p []byte) (Result, []byte) {
	if len(p) < 16 || len(p)-16 > BlockMsg || len(p) == 16 {
		return s.refuse(BadFrame)
	}
	id, off, data := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), p[16:]
	a := s.get(Up, id)
	if a == nil {
		return s.refuse(NotActive)
	}
	if off != a.next {
		return s.refuse(BadOrder)
	}
	if off+uint64(len(data)) > a.t.Size {
		s.failActive(a, AbortDelete)
		return s.refuse(TooBig)
	}
	req := binary.BigEndian.AppendUint64(nil, off)
	res, _ := s.helperDo(HWrite, append(req, data...), 0)
	if res != OK {
		s.drop(a)
		return s.refuse(res)
	}
	if a.h != nil {
		a.h.Write(data)
	}
	a.next += uint64(len(data))
	return OK, nil
}

// commit: the second signature. The part is renamed only when the
// signature verifies, names this transfer and exactly its declared size, every
// byte arrived, the bytes this service passed hash to it (a fresh transfer),
// and the helper's hash of what is on disk equals it.
func (s *Service) commit(v SessionView, p []byte) (Result, []byte) {
	c, err := ParseCommit(s.GrantPub, p)
	if err != nil {
		return s.refuse(BadAuth)
	}
	if c.Session != v.Session {
		return s.refuse(NotThis)
	}
	a := s.get(Up, c.ID)
	if a == nil {
		return s.refuse(NotActive)
	}
	if c.Size != a.t.Size || a.next != a.t.Size {
		s.failActive(a, AbortDelete)
		return s.refuse(SizeChanged)
	}
	if a.h != nil {
		var got [32]byte
		copy(got[:], a.h.Sum(nil))
		if got != c.SHA256 {
			s.failActive(a, AbortDelete)
			return s.refuse(Differs)
		}
	}
	req := append(append([]byte{}, c.SHA256[:]...), b2b(a.t.Replace))
	res, _ := s.helperDo(HFinish, req, 0)
	s.drop(a)
	if res != OK {
		if res == Removed {
			s.mu.Lock()
			s.Counts.Removed++
			s.mu.Unlock()
		}
		return s.refuse(res)
	}
	s.mu.Lock()
	s.Counts.Done++
	s.mu.Unlock()
	return OK, nil
}

// failActive: the transfer ends here, its part deleted (or kept).
func (s *Service) failActive(a *active, mode byte) {
	s.drop(a)
	s.helperDo(HAbort, []byte{a.t.Dir, mode}, 0)
}

// read: the next n bytes of the active download, in order; the helper's
// answer must be EXACTLY min(n, what is left) bytes.
func (s *Service) read(p []byte) (Result, []byte) {
	if len(p) != 20 {
		return s.refuse(BadFrame)
	}
	id, off, n := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), binary.BigEndian.Uint32(p[16:])
	a := s.get(Down, id)
	if a == nil {
		return s.refuse(NotActive)
	}
	if off != a.next || n == 0 || n > BlockMsg {
		return s.refuse(BadOrder)
	}
	left := a.t.Size - a.next
	if left == 0 {
		return s.refuse(TooBig)
	}
	want := uint64(n)
	if want > left {
		want = left
	}
	req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(nil, off), uint32(want))
	res, body := s.helperDo(HRead, req, int(want))
	if res != OK || uint64(len(body)) != want {
		if res == OK {
			s.failActive(a, AbortKeep) // short read: the file changed under us
			return s.refuse(SizeChanged)
		}
		s.drop(a)
		return s.refuse(res)
	}
	a.h.Write(body)
	a.next += want
	return OK, body
}

// endDown: a download's end, with THIS service's count and hash of the bytes
// it passed (the PC's word, relayed: the server's row says "the PC reported").
func (s *Service) endDown(p []byte) (Result, []byte) {
	if len(p) != 8 {
		return s.refuse(BadFrame)
	}
	a := s.get(Down, binary.BigEndian.Uint64(p))
	if a == nil {
		return s.refuse(NotActive)
	}
	if a.next != a.t.Size {
		return s.refuse(BadOrder)
	}
	s.helperDo(HAbort, []byte{Down, AbortKeep}, 0) // closes the read handle; nothing is deleted
	s.drop(a)
	out := binary.BigEndian.AppendUint64(nil, a.next)
	s.mu.Lock()
	s.Counts.Done++
	s.mu.Unlock()
	return OK, append(out, a.h.Sum(nil)...)
}

func (s *Service) abort(p []byte) (Result, []byte) {
	if len(p) != 9 || (p[8] != AbortDelete && p[8] != AbortKeep) {
		return BadFrame, nil
	}
	id := binary.BigEndian.Uint64(p)
	a := s.get(Up, id)
	mode := p[8]
	if a == nil {
		a = s.get(Down, id)
		mode = AbortKeep // a download's abort deletes nothing of the user's
	}
	if a == nil {
		return NotActive, nil
	}
	if mode == AbortKeep && a.t.Dir == Up && a.next == 0 {
		mode = AbortDelete // nothing written: nothing to resume
	}
	s.drop(a)
	if mode == AbortKeep && a.t.Dir == Up {
		s.mu.Lock()
		s.kept = append(s.kept, Part{Folder: a.t.Folder, Name: a.t.Name})
		s.mu.Unlock()
	}
	res, _ := s.helperDo(HAbort, []byte{a.t.Dir, mode}, 0)
	return res, nil
}

// list: never signed (names only, no contents, under a files grant);
// the WORKER checked the browser's MAC on it. The answer is the helper's
// bytes, copied, within ListBudget.
func (s *Service) list(p []byte) (Result, []byte) {
	if CheckFolder(string(p)) != "" {
		return s.refuse(Fields)
	}
	s.mu.Lock()
	s.Counts.Lists++
	s.mu.Unlock()
	return s.helperDoUpTo(HList, appendStr(nil, string(p)), ListBudget)
}

func (s *Service) clean(v SessionView, p []byte) (Result, []byte) {
	c, err := ParseClean(s.GrantPub, p)
	if err != nil {
		return s.refuse(BadAuth)
	}
	if c.Device != s.Device || c.Session != v.Session {
		return s.refuse(NotThis)
	}
	// the answer, per part in order, is the helper's RESULT byte for it (a
	// value helperDo already held to the closed list), never its body: the server
	// marks a part gone only on ok or not_found
	out := []byte{byte(len(c.Parts))}
	for _, part := range c.Parts {
		r, _ := s.helperDo(HClean, appendStr(appendStr(nil, part.Folder), part.Name), 0)
		out = append(out, byte(r))
	}
	return OK, out
}

// ---- the helper -------------------------------------------------------------

type fhelper struct {
	out    io.ReadCloser
	in     io.WriteCloser
	end    func()
	frames chan pipeFrame
	dead   chan struct{}
	once   sync.Once
}

type pipeFrame struct {
	typ byte
	p   []byte
}

func (h *fhelper) kill() {
	h.once.Do(func() {
		h.end()
		h.in.Close()
		h.out.Close()
	})
}

func newID() uint32 {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if id := binary.BigEndian.Uint32(b[:]); id != 0 {
			return id
		}
	}
}

// helperDo: one request whose answer body must be EXACTLY budget bytes.
func (s *Service) helperDo(op byte, payload []byte, budget int) (Result, []byte) {
	res, body := s.helperDoUpTo(op, payload, budget)
	if res == OK && len(body) != budget {
		s.dropHelperNow("an answer of another length than asked")
		return HelperFailed, nil
	}
	return res, body
}

// helperDoUpTo: one request to the helper and its answer, the same rules: the
// request read within the wait, an answer naming the id just sent, a known
// result byte, at most budget body bytes, within the wait. Anything else ends
// the helper. The body is copied, never read.
func (s *Service) helperDoUpTo(op byte, payload []byte, budget int) (Result, []byte) {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	h, res := s.ensureHelper()
	if h == nil {
		return res, nil
	}
	id := newID()
	req := append(binary.BigEndian.AppendUint32(nil, id), payload...)
	werr := make(chan error, 1)
	go func() { werr <- writePipe(h.in, op, req) }()
	select {
	case err := <-werr:
		if err != nil {
			s.dropHelper(h, "write: "+err.Error())
			return HelperFailed, nil
		}
	case <-h.dead:
		s.dropHelper(h, "it ended")
		return HelperFailed, nil
	case <-time.After(s.wait()):
		s.dropHelper(h, "it did not read the request in time")
		return HelperFailed, nil
	}
	select {
	case f := <-h.frames:
		if f.typ != TAnswer || len(f.p) < 5 || binary.BigEndian.Uint32(f.p) != id {
			s.dropHelper(h, "an answer to nothing it was asked")
			return HelperFailed, nil
		}
		r := Result(f.p[4])
		body := f.p[5:]
		if !r.Valid() || len(body) > budget || (r != OK && len(body) != 0) {
			s.dropHelper(h, "an answer outside its budget")
			return HelperFailed, nil
		}
		return r, body
	case <-h.dead:
		s.dropHelper(h, "it ended")
		return HelperFailed, nil
	case <-time.After(s.wait()):
		s.dropHelper(h, "no answer in time")
		return HelperFailed, nil
	}
}

func (s *Service) ensureHelper() (*fhelper, Result) {
	s.mu.Lock()
	if s.help != nil {
		h := s.help
		s.mu.Unlock()
		return h, OK
	}
	if s.starts >= 2 {
		s.mu.Unlock()
		return nil, HelperFailed
	}
	s.starts++
	s.Counts.HelperStarts++
	s.mu.Unlock()
	out, in, end, err := s.StartHelper()
	if err != nil {
		if errors.Is(err, ErrNoUser) {
			return nil, NoUser
		}
		s.logf("service: files helper: %v", err)
		return nil, HelperFailed
	}
	h := &fhelper{out: out, in: in, end: end, frames: make(chan pipeFrame), dead: make(chan struct{})}
	go func() {
		defer close(h.dead)
		for {
			// one frame read ahead at most, into a channel nobody reads
			// unasked: a flooding helper blocks itself, then is ended.
			typ, p, err := readPipe(out, ListBudget+5)
			if err != nil {
				return
			}
			select {
			case h.frames <- pipeFrame{typ, p}:
			case <-time.After(s.wait()):
				h.kill() // spoke out of turn
				return
			}
		}
	}()
	s.mu.Lock()
	s.help = h
	s.mu.Unlock()
	return h, OK
}

func (s *Service) dropHelper(h *fhelper, why string) {
	s.mu.Lock()
	if s.help == h {
		s.help = nil
	}
	// a transfer whose helper died cannot go on: the next helper has no
	// open part (it is cleaned or resumed later)
	s.up, s.down = nil, nil
	s.Counts.HelperKilled++
	s.mu.Unlock()
	s.logf("service: files helper ended: %s", why)
	h.kill()
}

func (s *Service) dropHelperNow(why string) {
	s.mu.Lock()
	h := s.help
	s.mu.Unlock()
	if h != nil {
		s.dropHelper(h, why)
	}
}
