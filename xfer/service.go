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
	"strings"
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
//
// Slow is not broken. Opening, listing, reading, deleting and the final hash
// can wait on the disk or on a file that is not on it yet (OneDrive's
// online-only files are fetched when they are opened or read; a folder there
// is filled in when it is first listed), so those answers get SlowWait, and
// the final hash more for a large file. A helper that misses even that is
// ended like any other, but a start lost to slowness alone is given back,
// at most MaxSlowRestarts times in a session: one slow folder must not end
// Files for the rest of the session, and a helper that keeps hanging still
// cannot be started in a loop.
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
	// HelperWait: how long the helper may take to read a request, and to answer
	// a write or an abort (0 = 5 s). SlowWait: how long it may take to answer
	// an open, a listing, a read or a delete (0 = DefaultSlowWait).
	HelperWait time.Duration
	SlowWait   time.Duration
	// User (optional): the console user's identity now (a SID), "" when nobody
	// is signed in. The first helper of a session binds the session's files to
	// that user; while another user is at the console the session's files are
	// refused (a transfer signed while one user was signed in never lands in
	// another user's folders). nil: no check (the tests).
	User func() (string, error)
	// StartActor starts the one-shot process of ONE rename or delete
	// (ServeAction) with the token of user (a SID; "": no User is set): its
	// stdout, stdin and a function that ends it and everything it started.
	// ErrNoUser when nobody is signed in, ErrOtherUser when somebody else is.
	// nil: an action is helper_failed.
	StartActor func(user string) (io.ReadCloser, io.WriteCloser, func(), error)
	Logf       func(string, ...any)
	// actionMax: tests only (0 = ActionRunMax).
	actionMax time.Duration

	// viewMu: requests are answered side by side since the actions, and one that
	// read the old session must not reset the new one (current).
	viewMu sync.Mutex

	mu      sync.Mutex
	session [16]byte
	spent   SpentIDs // transfer ids seen in this session (one use); End does not forget them
	up      *active
	// upTaken: a request that takes the up slot is being handed over, or a rename
	// or a delete runs. It outlives the session: the action does.
	upTaken bool
	down    *active
	help    *fhelper
	starts  int
	// slowEnds: helpers of this session ended only because an answer was late
	// (each gives its start back, at most MaxSlowRestarts)
	slowEnds int
	// user: the console user this session's files are bound to ("" until the
	// first helper started)
	user string
	// kept: the parts this session's drops kept (AbortKeep). A revoke end
	// deletes them too (the files connection can close, and the worker
	// abort as a drop, before the session's revoke reaches either side).
	kept []Part
	// listed: for each folder this session listed (listedKey), the serial number of
	// the volume it was on at the last list. An action must be on that volume (act.go,
	// compare): the same path may lead to another USB stick now.
	listed map[string]uint32
	// one helper request at a time: a semaphore, so End can give up waiting
	// for a slow request and end the helper instead (lockHelper)
	hsemOnce sync.Once
	hsem     chan struct{}

	Counts struct {
		Refused, Started, Done, HelperStarts, HelperKilled, Lists, Removed, EndDeleted uint64
		// SlowEnds: helpers ended because an answer did not come within its
		// (slow) wait; OtherUser: requests refused because another user was at
		// the console
		SlowEnds, OtherUser uint64
		// Folders: make-folder requests the helper answered (Dir 3)
		Folders uint64
		// Actions: renames and deletes handed to their process
		Actions uint64
	}
}

const (
	// DefaultSlowWait: an open, a listing, a read or a delete (Service.SlowWait).
	DefaultSlowWait = 60 * time.Second
	// FinishRate: the slowest disk the final hash of an upload is allowed for,
	// in bytes a second: a commit's answer gets SlowWait plus its size at this
	// rate (1 GiB: about 2 minutes more).
	FinishRate = 8 << 20
	// MaxSlowRestarts: helpers a session may start again after one was ended
	// only for being slow (beside the two starts every session has).
	MaxSlowRestarts = 4
)

// SessionView: what the service registered.
type SessionView struct {
	Session [16]byte
	Link    uint64
	Rights  grant.Rights
	Live    bool // the grant has not run out (expiry + skew)
}

// ErrNoUser: nobody is signed in at the console (no files then).
var ErrNoUser = errors.New("xfer: nobody is signed in at the console")

// ErrOtherUser: not the user this session's files are bound to.
var ErrOtherUser = errors.New("xfer: another user is signed in at the console")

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

func (s *Service) slowWait() time.Duration {
	if s.SlowWait > 0 {
		return s.SlowWait
	}
	return DefaultSlowWait
}

// answerWait: how long the helper may take to answer op.
func (s *Service) answerWait(op byte) time.Duration {
	switch op {
	case HOpen, HOpenDown, HList, HRead, HClean, HFinish:
		return s.slowWait()
	case HMkdir: // an action's clock
		return min(s.slowWait(), ActionRunMax)
	}
	return s.wait()
}

// finishWait: the answer to the final hash of an upload of size bytes.
func (s *Service) finishWait(size uint64) time.Duration {
	return s.slowWait() + time.Duration(size/FinishRate)*time.Second
}

func (s *Service) sem() chan struct{} {
	s.hsemOnce.Do(func() { s.hsem = make(chan struct{}, 1) })
	return s.hsem
}

// lockHelper: the helper is ours for one request. d > 0: give up after d.
func (s *Service) lockHelper(d time.Duration) bool {
	if d <= 0 {
		s.sem() <- struct{}{}
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case s.sem() <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (s *Service) unlockHelper() { <-s.sem() }

func (s *Service) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

// Serve answers the worker's files pipe until it ends: one request after the
// other, but a rename or a delete beside them, so a slow one holds up neither a
// download's reads nor an abort nor the session's end. Requests are taken off the
// pipe at once and their time noted: an action that waited here counts it. Only with
// maxActs renames and deletes unanswered is nothing more read, so a worker that sends
// them and reads no answers fills its own pipe and not this process.
func (s *Service) Serve(r io.Reader, w io.Writer) error {
	defer s.End(false)
	var wmu sync.Mutex
	answer := func(q pipeRequest) error {
		res, out := s.handle(q.typ, q.p[4:], q.came)
		a := append(append(append([]byte{}, q.p[:4]...), byte(res)), out...)
		wmu.Lock()
		defer wmu.Unlock()
		return writePipe(w, TAnswer, a)
	}
	reqs, done, acts := make(chan pipeRequest, 8), make(chan struct{}), make(chan struct{}, maxActs)
	defer close(done)
	var end error // read only after reqs is closed
	go func() {
		defer close(reqs)
		for {
			typ, p, err := readPipe(r, MaxPipe)
			if err == nil && len(p) < 4 {
				err = ErrPipe
			}
			if err != nil {
				end = err
				return
			}
			q := pipeRequest{typ, p, time.Now()}
			if typ == TAct {
				select {
				case acts <- struct{}{}:
				case <-done:
					return
				}
				go func() { answer(q); <-acts }() // the up slot lets one run at a time
				continue
			}
			select {
			case reqs <- q:
			case <-done:
				return
			}
		}
	}()
	for q := range reqs {
		if err := answer(q); err != nil {
			return err
		}
	}
	return end
}

// maxActs: one that runs and three that are being refused.
const maxActs = 4

type pipeRequest struct {
	typ  byte
	p    []byte
	came time.Time
}

// current: the registered session, whatever its rights; a change of session
// forgets every transfer of the old one.
func (s *Service) current() (SessionView, bool) {
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	v, ok := s.View()
	if !ok {
		return v, false
	}
	s.mu.Lock()
	if v.Session != s.session {
		s.resetLocked(v.Session)
	}
	s.mu.Unlock()
	return v, true
}

// usable: the session names files and has not run out.
func (v SessionView) usable() Result {
	if !FilesAllowed(v.Rights) {
		return NoRight
	}
	if !v.Live {
		return Expired
	}
	return OK
}

func (s *Service) resetLocked(sid [16]byte) {
	s.session, s.up, s.down, s.starts, s.kept, s.listed = sid, nil, nil, 0, nil, nil
	if s.help != nil {
		go s.help.kill()
		s.help = nil
	}
	s.slowEnds, s.user = 0, ""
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
	// A request still in flight (a slow listing, a read of a file being
	// fetched) is not waited for longer than a plain request: the helper is
	// ended, which ends that request, and what it held is left for the ProxyLink server's
	// clean list.
	if !s.lockHelper(s.wait()) {
		s.dropHelperNow("the session ended while a request was still waiting for it")
		s.lockHelper(0)
	}
	s.unlockHelper()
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
	s.help, s.up, s.down, s.starts, s.kept, s.listed = nil, nil, nil, 0, nil, nil
	s.slowEnds, s.user = 0, ""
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
func (s *Service) Handle(typ byte, p []byte) (Result, []byte) { return s.handle(typ, p, time.Now()) }

// handle: came is when the request came off the pipe.
func (s *Service) handle(typ byte, p []byte, came time.Time) (Result, []byte) {
	v, ok := s.current()
	switch typ {
	case TTransfer: // it looks at the id before the grant (gate.go)
		return s.transfer(v, ok, typ, p, came)
	case TMkdir, TAct:
		if len(p) < 4 {
			return s.refuse(BadFrame)
		}
		held := time.Duration(binary.BigEndian.Uint32(p)) * time.Millisecond
		return s.transfer(v, ok, typ, p[4:], came.Add(-held))
	}
	r := NoRight
	if ok {
		r = v.usable()
	}
	if r != OK {
		if typ == TAbort { // stopping is always allowed
			return s.abort(p)
		}
		return s.refuse(r)
	}
	switch typ {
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
		return s.list(v, p)
	case TClean:
		return s.clean(v, p)
	}
	return s.refuse(BadFrame)
}

// transfer: registered is false when no session is (v is then empty). came: when
// the worker took its frame off the connection.
func (s *Service) transfer(v SessionView, registered bool, typ byte, p []byte, came time.Time) (Result, []byte) {
	t, err := ParseTransfer(s.GrantPub, p)
	if err != nil {
		if errors.Is(err, ErrAuth) {
			return s.refuse(BadAuth)
		}
		return s.refuse(BadFrame)
	}
	if isAct(t.Dir) != (typ == TAct) || typ == TMkdir && t.Dir != MakeFolder {
		return s.refuse(BadFrame) // an action never sits in the requests' queue, and nothing else skips it
	}
	if !registered {
		// the session ended: an id that acted in it is still replayed
		if t.Device == s.Device && !s.spent.Take(t.Session, t.ID) {
			return s.refuse(Replayed)
		}
		return s.refuse(NoRight)
	}
	slot := &s.up
	if t.Dir == Down {
		slot = &s.down
	}
	took, user := false, ""
	defer func() {
		if took {
			s.mu.Lock()
			s.upTaken = false
			s.mu.Unlock()
		}
	}()
	// used even when refused: one try per signature
	if r := deliver(&s.spent, t, sameAnswer(t, s.Device, v.Link, v.Session), v.usable, func() Result {
		s.mu.Lock()
		defer s.mu.Unlock()
		if *slot != nil || t.Dir != Down && s.upTaken {
			return Busy // one upload and one download at a time
		}
		if t.Dir != Down {
			s.upTaken, took = true, true
		}
		return OK
	}, func() Result {
		if !isAct(t.Dir) {
			return OK // ensureHelper looks, when it starts one
		}
		r := s.sameUser()
		s.mu.Lock()
		user = s.user
		s.mu.Unlock()
		return r
	}, func() Result { return heldTooLong(t.Dir, came) }); r != OK {
		return s.refuse(r)
	}

	if isAct(t.Dir) {
		s.mu.Lock()
		s.Counts.Actions++
		listed := uint32(0)
		if s.session == v.Session {
			listed = s.listed[listedKey(t.Folder)]
		}
		s.mu.Unlock()
		return s.act(t, listed, user, came), nil
	}

	base := t.Folder[:t.Base] // "" without a batch; Check held it a whole-component prefix
	if t.Dir == MakeFolder {
		// one folder level, by the helper as the user: no data,
		// no part, nothing held; the up slot stays free for the next request
		// and the helper's own one-up rule refuses it beside an open upload.
		// The time it was held is looked at again right before it is handed over:
		// the helper may have had to be started.
		res, _ := s.helperDoUpToFor(HMkdir, appendStr(appendStr(appendStr(nil, t.Folder), t.Name), base), 0, s.answerWait(HMkdir),
			func() Result { return heldTooLong(t.Dir, came) })
		s.mu.Lock()
		if s.session != v.Session {
			s.mu.Unlock()
			return s.refuse(SessionEnded)
		}
		s.Counts.Folders++
		s.mu.Unlock()
		return res, nil
	}
	var req []byte
	op := byte(HOpen)
	if t.Dir == Up {
		req = appendStr(appendStr(nil, t.Folder), t.Name)
		req = binary.BigEndian.AppendUint64(req, t.Size)
		req = binary.BigEndian.AppendUint64(req, t.Offset)
		req = append(req, b2b(t.Replace))
		req = appendStr(req, base)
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
	res, _ := s.helperDoFor(HFinish, req, 0, s.finishWait(a.t.Size))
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
// bytes, copied, within ListBudget. Only the volume's number before them is
// read, and stays here.
func (s *Service) list(v SessionView, p []byte) (Result, []byte) {
	if CheckListFolder(string(p)) != "" {
		return s.refuse(Fields)
	}
	s.mu.Lock()
	s.Counts.Lists++
	s.mu.Unlock()
	res, b := s.helperDoUpTo(HList, appendStr(nil, string(p)), listHead+ListBudget)
	if res != OK {
		return res, nil
	}
	if len(b) < listHead {
		s.dropHelperNow("a listing without its volume")
		return HelperFailed, nil
	}
	s.mu.Lock()
	if s.session == v.Session {
		if s.listed == nil || len(s.listed) >= maxListed {
			s.listed = map[string]uint32{} // what is forgotten is refused until it is listed again
		}
		s.listed[listedKey(string(p))] = binary.BigEndian.Uint32(b)
	}
	s.mu.Unlock()
	return OK, b[listHead:]
}

// maxListed: the folders whose volume a session remembers.
const maxListed = 4096

// listedKey: a folder as the page names it, in the list and in what is signed.
func listedKey(folder string) string { return strings.ToLower(strings.TrimRight(folder, `\`)) }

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

// ---- a rename or a delete ----------------------------------------------------

// act hands t to its own process and waits for its one answer, outside the
// helper's lock and outside the requests' queue. From here on no word of the
// service's own is said but helper_failed: not when the
// grant runs out, not when the session ends, which does not end the action
// either. The answer must be one that process may give; anything else, or none
// within ActionRunMax, is helper_failed, and the process is ended.
//
// "From here on" is the moment the request is written. Starting the process has no
// limit of its own (a slow disk, security software), so the clocks are looked at
// again when it is there, as for a make-folder: too late, and it is ended with
// nothing written (busy).
func (s *Service) act(t Transfer, listed uint32, user string, came time.Time) Result {
	if s.StartActor == nil {
		return HelperFailed
	}
	most := ActionRunMax
	if s.actionMax > 0 {
		most = s.actionMax
	}
	late := time.NewTimer(most)
	defer late.Stop()
	out, in, end, err := s.StartActor(user)
	switch {
	case errors.Is(err, ErrNoUser): // nothing was handed over
		return NoUser
	case errors.Is(err, ErrOtherUser):
		return SessionEnded
	case err != nil:
		s.logf("service: files action: %v", err)
		return HelperFailed
	}
	defer func() {
		end()
		in.Close()
		out.Close()
	}()
	select {
	case <-late.C:
		s.logf("service: files action: its process took too long to start")
		return Busy
	default:
	}
	if r := heldTooLong(t.Dir, came); r != OK {
		return r
	}
	id := newID()
	got := make(chan Result, 1)
	go func() {
		if writePipe(in, HAct, append(binary.BigEndian.AppendUint32(nil, id), actRequest(t, listed)...)) != nil {
			got <- HelperFailed
			return
		}
		typ, p, err := readPipe(out, 5)
		if err != nil || typ != TAnswer || len(p) != 5 || binary.BigEndian.Uint32(p) != id {
			got <- HelperFailed
			return
		}
		got <- Result(p[4])
	}()
	select {
	case r := <-got:
		switch ActionWordWhen(t.Dir, t.Flags&FlagPermanent != 0, r.String()) {
		case SaysAfter, SaysBoth:
			return r
		}
		return HelperFailed
	case <-late.C:
		s.logf("service: files action ended: no answer in time")
		return HelperFailed
	}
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
	return s.helperDoFor(op, payload, budget, s.answerWait(op))
}

func (s *Service) helperDoFor(op byte, payload []byte, budget int, wait time.Duration) (Result, []byte) {
	res, body := s.helperDoUpToFor(op, payload, budget, wait)
	if res == OK && len(body) != budget {
		s.dropHelperNow("an answer of another length than asked")
		return HelperFailed, nil
	}
	return res, body
}

// helperDoUpTo: one request to the helper and its answer, the same rules: the
// request read within the wait, an answer naming the id just sent, a known
// result byte, at most budget body bytes, within the answer's wait (slow for
// what can wait on the disk, answerWait). Anything else ends the helper. The
// body is copied, never read.
func (s *Service) helperDoUpTo(op byte, payload []byte, budget int) (Result, []byte) {
	return s.helperDoUpToFor(op, payload, budget, s.answerWait(op))
}

// last (optional): one more look when the helper is there and free, right before
// the request is written; not ok: nothing is written.
func (s *Service) helperDoUpToFor(op byte, payload []byte, budget int, answer time.Duration, last ...func() Result) (Result, []byte) {
	s.lockHelper(0)
	defer s.unlockHelper()
	h, res := s.ensureHelper()
	if h == nil {
		return res, nil
	}
	for _, look := range last {
		if r := look(); r != OK {
			return r, nil
		}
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
	case <-time.After(answer):
		s.dropSlowHelper(h)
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
	s.mu.Unlock()
	// a new helper: only for the user this session's files are bound to (a
	// helper runs as the user who was signed in when it started, and ends with
	// that user's sign-out, so the start is where a change of user shows)
	if r := s.sameUser(); r != OK {
		return nil, r
	}
	s.mu.Lock()
	if s.starts >= 2+min(s.slowEnds, MaxSlowRestarts) {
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
			typ, p, err := readPipe(out, maxAnswer)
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

// dropSlowHelper: the helper did not answer within the answer's wait. It is
// ended like any other, and its start is given back (MaxSlowRestarts).
func (s *Service) dropSlowHelper(h *fhelper) {
	s.mu.Lock()
	if s.help == h {
		s.slowEnds++
		s.Counts.SlowEnds++
	}
	s.mu.Unlock()
	s.dropHelper(h, "no answer in time")
}

// sameUser: OK while no user is bound yet, or the bound user is the one at the
// console now. Another user refuses (session_ended), nobody refuses (no_user).
// The first answer binds the session.
func (s *Service) sameUser() Result {
	if s.User == nil {
		return OK
	}
	u, err := s.User()
	if err != nil {
		if errors.Is(err, ErrNoUser) {
			return NoUser
		}
		return HelperFailed
	}
	if u == "" {
		return NoUser
	}
	s.mu.Lock()
	if s.user == "" {
		s.user = u
	}
	other := s.user != u
	if other {
		s.Counts.OtherUser++
		s.up, s.down = nil, nil
	}
	s.mu.Unlock()
	if other {
		return SessionEnded
	}
	return OK
}

func (s *Service) dropHelperNow(why string) {
	s.mu.Lock()
	h := s.help
	s.mu.Unlock()
	if h != nil {
		s.dropHelper(h, why)
	}
}
