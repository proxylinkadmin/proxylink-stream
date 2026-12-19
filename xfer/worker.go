// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// FileConn is the file connection as the worker and ingest see it (a pcctl
// connection in files mode; tests may use the same).
type FileConn interface {
	Write(typ byte, p []byte) error
	Read() (byte, []byte, error)
	Close() error
}

// Client is the worker's side of the files pipe to the service: one request
// at a time, an answer with the id it sent, within Wait.
type Client struct {
	Wait    time.Duration
	mu      sync.Mutex
	w       io.Writer
	ans     chan []byte
	dead    chan struct{}
	Dropped atomic.Uint64
}

func NewClient(r io.Reader, w io.Writer) *Client {
	c := &Client{w: w, ans: make(chan []byte, 2), dead: make(chan struct{})}
	go func() {
		defer close(c.dead)
		for {
			typ, p, err := readPipe(r, ListBudget+5)
			if err != nil || typ != TAnswer || len(p) < 5 {
				return
			}
			select {
			case c.ans <- p:
			default:
			}
		}
	}()
	return c
}

func (c *Client) Ask(typ byte, p []byte) (Result, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := newID()
	if writePipe(c.w, typ, append(binary.BigEndian.AppendUint32(nil, id), p...)) != nil {
		return Busy, nil
	}
	wait := c.Wait
	if wait <= 0 {
		wait = 15 * time.Second // the service's own helper waits are 2 x 5 s
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case a := <-c.ans:
			if binary.BigEndian.Uint32(a) != id {
				c.Dropped.Add(1)
				continue
			}
			return Result(a[4]), a[5:]
		case <-c.dead:
			return Busy, nil
		case <-t.C:
			return Busy, nil
		}
	}
}

// Worker is the files part of ONE session in the worker (SYSTEM, restricted
// token, holds the network). It owns the file connection, checks every frame
// from ingest against the session's grant and the transfer's signature
// BEFORE the service checks them again, paces downloads at the rate
// ingest gives, follows the input desktop and never opens a
// path of the user's: every file operation is the helper's, through the
// service.
type Worker struct {
	Conn FileConn
	Svc  interface {
		Ask(byte, []byte) (Result, []byte)
	}
	GrantPub ed25519.PublicKey
	Device   string
	Link     uint64
	Session  [16]byte
	Rights   grant.Rights
	InputKey []byte // the session's input key (opened from the grant): list MACs
	// ListSeq: the listing sequence of the SESSION: a Worker is new on
	// every files connection, so a relay that drops one cannot replay the
	// page's earlier MAC'd list requests on the next. nil: the worker's own.
	ListSeq *ListSeq
	// Live: the session's grant has not run out (the worker's own check).
	Live func() bool
	// Desktop: the input desktop's name ("Default" while in use). nil: always.
	Desktop   func() string
	LockGrace time.Duration // 0 = 2 minutes
	Logf      func(string, ...any)
	// ackStep: bytes between upload acks (0 = TimeEvery). Tests only: a PC
	// older PCs acked every AckEvery.
	ackStep uint64

	mu   sync.Mutex
	used map[uint64]bool
	up   *wUp
	down *wDown
	lim  *Limiter
	// A commit or a clean that arrived while the PC was locked waits
	// here for the unlock (a commit is aborted at the grace with its part)
	pendCommit []byte
	pendClean  []byte
	paused     atomic.Bool
	lockedAt   time.Time
	revoked    atomic.Bool

	Counts struct {
		Refused, BadMAC, DroppedWhilePaused, Started, HeldWhileLocked uint64
	}
}

// ListSeq: the highest listing sequence a session accepted.
type ListSeq struct {
	mu sync.Mutex
	v  uint64
}

// Take: seq is accepted only when it is higher than every one before it.
func (l *ListSeq) Take(seq uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq <= l.v {
		return false
	}
	l.v = seq
	return true
}

type wUp struct {
	t        Transfer
	next     uint64
	lastAck  uint64
	resuming bool // after a pause: frames before next are stale and dropped
}

type wDown struct {
	t      Transfer
	acked  atomic.Uint64
	cancel context.CancelFunc
}

func (w *Worker) logf(f string, a ...any) {
	if w.Logf != nil {
		w.Logf(f, a...)
	}
}

func (w *Worker) desk() string {
	if w.Desktop == nil {
		return "Default"
	}
	return w.Desktop()
}

func (w *Worker) grace() time.Duration {
	if w.LockGrace > 0 {
		return w.LockGrace
	}
	return 2 * time.Minute
}

// ListTag is the browser's MAC on a listing request (the input key's: the
// edge and ingest cannot make it, so a compromised edge cannot list folders).
func ListTag(key []byte, session [16]byte, seq uint64, folder string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("PLFL1"))
	m.Write(session[:])
	m.Write(binary.BigEndian.AppendUint64(nil, seq))
	m.Write([]byte(folder))
	return m.Sum(nil)[:16]
}

func endFrame(id uint64, r Result, size uint64, sha []byte) []byte {
	b := binary.BigEndian.AppendUint64(nil, id)
	b = append(b, byte(r))
	b = binary.BigEndian.AppendUint64(b, size)
	var s [32]byte
	copy(s[:], sha)
	return append(b, s[:]...)
}

// Run serves the file connection until it ends or ctx is done. The first
// frame must name this session.
func (w *Worker) Run(ctx context.Context) error {
	w.used = map[uint64]bool{}
	if w.ListSeq == nil {
		w.ListSeq = &ListSeq{}
	}
	w.lim = NewLimiter(0) // nothing moves until ingest gives a rate
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer w.finish()
	go func() { <-ctx.Done(); w.Conn.Close() }()
	go w.watchDesktop(ctx)
	typ, p, err := w.Conn.Read()
	if err != nil || typ != FHello || len(p) != 16 || [16]byte(p) != w.Session {
		return errors.New("xfer: the file connection did not name this session")
	}
	for {
		typ, p, err := w.Conn.Read()
		if err != nil {
			return err
		}
		if err := w.frame(ctx, typ, p); err != nil {
			return err
		}
	}
}

// Stop: the session ends on a revoke (a rights change, a renew refused, a
// server Stop that says revoke): an upload's part is DELETED (a revoke means
// stop, not pause). A plain network drop (Run returning on a read error)
// keeps it for a resume instead. Run returns only after finish has its
// answer, and the session tells the service it ended only after that.
func (w *Worker) Stop() {
	w.revoked.Store(true)
	w.Conn.Close()
}

func (w *Worker) finish() {
	w.mu.Lock()
	up, down := w.up, w.down
	w.up, w.down = nil, nil
	w.mu.Unlock()
	mode := AbortKeep
	if w.revoked.Load() {
		mode = AbortDelete
	}
	if up != nil {
		w.Svc.Ask(TAbort, append(binary.BigEndian.AppendUint64(nil, up.t.ID), mode))
	}
	if down != nil {
		down.cancel()
		w.Svc.Ask(TAbort, append(binary.BigEndian.AppendUint64(nil, down.t.ID), AbortKeep))
	}
}

func (w *Worker) ok() Result {
	if !FilesAllowed(w.Rights) {
		return NoRight
	}
	if w.Live != nil && !w.Live() {
		return Expired
	}
	return OK
}

func (w *Worker) frame(ctx context.Context, typ byte, p []byte) error {
	switch typ {
	case FTransfer:
		w.transfer(ctx, p)
	case FData:
		return w.data(p)
	case FCommit:
		w.commit(p)
	case FAbort:
		if len(p) == 8 {
			w.abort(binary.BigEndian.Uint64(p), Aborted)
		}
	case FList:
		w.list(p)
	case FWindow:
		if len(p) == 16 {
			w.mu.Lock()
			d := w.down
			w.mu.Unlock()
			if d != nil && d.t.ID == binary.BigEndian.Uint64(p) {
				if off := binary.BigEndian.Uint64(p[8:]); off > d.acked.Load() {
					d.acked.Store(off)
				}
			}
		}
	case FRate:
		if len(p) == 4 {
			w.lim.SetRate(int(binary.BigEndian.Uint32(p)))
		}
	case FClean:
		if w.ok() == OK {
			w.clean(p)
		}
	default:
		return errors.New("xfer: an unknown frame on the file connection")
	}
	return nil
}

func (w *Worker) refuse(id uint64, r Result) {
	w.mu.Lock()
	w.Counts.Refused++
	w.mu.Unlock()
	w.Conn.Write(FEnd, endFrame(id, r, 0, nil))
}

func (w *Worker) transfer(ctx context.Context, p []byte) {
	t, err := ParseTransfer(w.GrantPub, p)
	if err != nil {
		if errors.Is(err, ErrAuth) {
			w.refuse(0, BadAuth)
		} else {
			w.refuse(0, BadFrame)
		}
		return
	}
	if err := t.Check(w.Device, w.Link, w.Session); err != nil {
		if errors.Is(err, ErrNotThis) {
			w.refuse(t.ID, NotThis)
		} else {
			w.refuse(t.ID, Fields)
		}
		return
	}
	if r := w.ok(); r != OK {
		w.refuse(t.ID, r)
		return
	}
	w.mu.Lock()
	if w.used[t.ID] {
		w.mu.Unlock()
		w.refuse(t.ID, Replayed)
		return
	}
	w.used[t.ID] = true
	busy := t.Dir == Up && w.up != nil || t.Dir == Down && w.down != nil
	w.mu.Unlock()
	if busy {
		w.refuse(t.ID, Busy)
		return
	}
	if w.desk() != "Default" { // not while locked, at sign-in or on a UAC prompt
		w.refuse(t.ID, Locked)
		return
	}
	if r, _ := w.Svc.Ask(TTransfer, p); r != OK {
		if r == Busy || r == HelperFailed {
			// Busy is also what Ask says when the service did not
			// answer in time; it may still open the transfer after this, so
			// it is told to drop it (by THIS id: another transfer's slot is
			// never touched). The service answers requests in order.
			w.Svc.Ask(TAbort, append(binary.BigEndian.AppendUint64(nil, t.ID), AbortDelete))
		}
		w.refuse(t.ID, r)
		return
	}
	w.mu.Lock()
	w.Counts.Started++
	if t.Dir == Up {
		w.up = &wUp{t: t, next: t.Offset, lastAck: t.Offset}
		w.mu.Unlock()
		w.Conn.Write(FAck, append(binary.BigEndian.AppendUint64(nil, t.ID), binary.BigEndian.AppendUint64(nil, t.Offset)...))
		return
	}
	dctx, cancel := context.WithCancel(ctx)
	d := &wDown{t: t, cancel: cancel}
	w.down = d
	w.mu.Unlock()
	go w.pump(dctx, d)
}

// data: an upload's bytes, in order, never past the declared size. While the
// PC is locked they are dropped (ingest resumes from the offset in 'p').
func (w *Worker) data(p []byte) error {
	if len(p) <= 16 || len(p)-16 > DataMsg {
		return errors.New("xfer: a data frame of the wrong size")
	}
	id, off, b := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), p[16:]
	w.mu.Lock()
	u := w.up
	w.mu.Unlock()
	if u == nil || u.t.ID != id {
		w.mu.Lock()
		w.Counts.Refused++
		w.mu.Unlock()
		return nil // a stale frame of a transfer that ended
	}
	if w.paused.Load() {
		w.mu.Lock()
		w.Counts.DroppedWhilePaused++
		w.mu.Unlock()
		return nil
	}
	w.mu.Lock()
	next, resuming := u.next, u.resuming
	w.mu.Unlock()
	if off != next {
		if resuming {
			return nil // in flight around the pause: ingest resends from next
		}
		w.abort(id, BadOrder)
		return nil
	}
	if off+uint64(len(b)) > u.t.Size {
		w.abort(id, TooBig)
		return nil
	}
	if r := w.ok(); r != OK {
		w.abort(id, r)
		return nil
	}
	req := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), off)
	if r, _ := w.Svc.Ask(TWrite, append(req, b...)); r != OK {
		w.mu.Lock()
		if w.up == u {
			w.up = nil
		}
		w.mu.Unlock()
		w.Conn.Write(FEnd, endFrame(id, r, next, nil))
		return nil
	}
	w.mu.Lock()
	u.resuming = false
	u.next += uint64(len(b))
	next = u.next
	step := uint64(TimeEvery)
	if w.ackStep > 0 {
		step = w.ackStep
	}
	ack := next-u.lastAck >= step || next == u.t.Size
	if ack {
		u.lastAck = next
	}
	w.mu.Unlock()
	if ack {
		w.Conn.Write(FAck, append(binary.BigEndian.AppendUint64(nil, id), binary.BigEndian.AppendUint64(nil, next)...))
	}
	return nil
}

func (w *Worker) commit(p []byte) {
	c, err := ParseCommit(w.GrantPub, p)
	if err != nil || c.Session != w.Session {
		w.mu.Lock()
		w.Counts.Refused++
		w.mu.Unlock()
		return // nothing to answer: the transfer waits for a real commit
	}
	w.mu.Lock()
	u := w.up
	var next uint64
	if u != nil {
		next = u.next
	}
	if u != nil && u.t.ID == c.ID && (w.paused.Load() || w.desk() != "Default") {
		// The locked-PC rule: the rename that makes the file appear never happens on a
		// locked PC; it waits for the unlock, or is aborted at the grace with
		// its part (watchDesktop)
		w.pendCommit = append([]byte(nil), p...)
		w.Counts.HeldWhileLocked++
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	if u == nil || u.t.ID != c.ID {
		return
	}
	if next != u.t.Size || c.Size != u.t.Size {
		w.abort(u.t.ID, SizeChanged)
		return
	}
	r, _ := w.Svc.Ask(TCommit, p)
	w.mu.Lock()
	if w.up == u {
		w.up = nil
	}
	w.mu.Unlock()
	w.Conn.Write(FEnd, endFrame(c.ID, r, next, c.SHA256[:]))
}

// clean: the server's signed list of parts, done by the helper through the
// service, the PC's per-part answer sent back (the server marks a part
// gone only from that answer). Not while locked: it waits for the
// unlock, or is simply listed again at the next pairing.
func (w *Worker) clean(p []byte) {
	if w.paused.Load() || w.desk() != "Default" {
		w.mu.Lock()
		w.pendClean = append([]byte(nil), p...)
		w.Counts.HeldWhileLocked++
		w.mu.Unlock()
		return
	}
	r, body := w.Svc.Ask(TClean, p)
	if r != OK || len(body) < 1 || int(body[0]) != len(body)-1 || len(body)-1 > MaxClean {
		return
	}
	for _, b := range body[1:] {
		if !Result(b).Valid() {
			return
		}
	}
	w.Conn.Write(FCleaned, body)
}

func (w *Worker) abort(id uint64, why Result) {
	w.mu.Lock()
	var dir byte
	if w.up != nil && w.up.t.ID == id {
		dir, w.up = Up, nil
		w.pendCommit = nil
	} else if w.down != nil && w.down.t.ID == id {
		dir = Down
		w.down.cancel()
		w.down = nil
	}
	w.mu.Unlock()
	if dir == 0 {
		return
	}
	w.Svc.Ask(TAbort, append(binary.BigEndian.AppendUint64(nil, id), AbortDelete))
	w.Conn.Write(FEnd, endFrame(id, why, 0, nil))
}

// pump sends a download, paced at the limiter's rate, within the window, and
// not while the PC is locked.
func (w *Worker) pump(ctx context.Context, d *wDown) {
	var off uint64
	for off < d.t.Size {
		for w.paused.Load() || off-d.acked.Load() >= Window {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		n := uint64(DataMsg)
		if left := d.t.Size - off; left < n {
			n = left
		}
		if err := w.lim.Wait(ctx, int(n)); err != nil {
			return
		}
		if r := w.ok(); r != OK {
			w.abort(d.t.ID, r)
			return
		}
		req := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, d.t.ID), off), uint32(n))
		r, b := w.Svc.Ask(TRead, req)
		if ctx.Err() != nil {
			return
		}
		if r != OK || uint64(len(b)) != n {
			w.mu.Lock()
			if w.down == d {
				w.down = nil
			}
			w.mu.Unlock()
			if r == OK {
				r = SizeChanged
			}
			w.Conn.Write(FEnd, endFrame(d.t.ID, r, off, nil))
			return
		}
		hdr := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, d.t.ID), off)
		if w.Conn.Write(FDown, append(hdr, b...)) != nil {
			return
		}
		off += n
	}
	r, b := w.Svc.Ask(TEndDown, binary.BigEndian.AppendUint64(nil, d.t.ID))
	w.mu.Lock()
	if w.down == d {
		w.down = nil
	}
	w.mu.Unlock()
	if r != OK || len(b) != 40 {
		w.Conn.Write(FEnd, endFrame(d.t.ID, r, off, nil))
		return
	}
	w.Conn.Write(FEnd, endFrame(d.t.ID, OK, binary.BigEndian.Uint64(b), b[8:]))
}

// list: only with the browser's MAC over (session, seq, folder) under the
// input key, the seq strictly increasing.
func (w *Worker) list(p []byte) {
	r := &reader{b: p}
	seq := r.u64()
	folder := string(r.bytes(int(r.u16())))
	tag := r.bytes(16)
	if r.bad || len(r.b) != 0 {
		return
	}
	reply := func(res Result, more bool, data []byte) {
		b := append(binary.BigEndian.AppendUint64(nil, seq), byte(res), b2b(more))
		w.Conn.Write(FListing, append(b, data...))
	}
	if w.InputKey == nil || !hmac.Equal(tag, ListTag(w.InputKey, w.Session, seq, folder)) {
		w.mu.Lock()
		w.Counts.BadMAC++
		w.mu.Unlock()
		reply(BadMAC, false, nil)
		return
	}
	if !w.ListSeq.Take(seq) {
		reply(Replayed, false, nil)
		return
	}
	if res := w.ok(); res != OK {
		reply(res, false, nil)
		return
	}
	if w.desk() != "Default" {
		reply(Locked, false, nil)
		return
	}
	res, body := w.Svc.Ask(TList, []byte(folder))
	if res != OK {
		reply(res, false, nil)
		return
	}
	for len(body) > DataMsg {
		reply(OK, true, body[:DataMsg])
		body = body[DataMsg:]
	}
	reply(OK, false, body)
}

// watchDesktop: the locked-PC rule. Locked (or sign-in, or a UAC prompt) during a
// transfer: pause and say so; back on Default: go on from where the PC is;
// still locked after the grace: abort, the part deleted.
func (w *Worker) watchDesktop(ctx context.Context) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if w.Live != nil && !w.Live() {
			// the grant ran out (no renew came): what is active is aborted and
			// an upload's part deleted, as on a revoke
			w.mu.Lock()
			var ids []uint64
			if w.up != nil {
				ids = append(ids, w.up.t.ID)
			}
			if w.down != nil {
				ids = append(ids, w.down.t.ID)
			}
			w.mu.Unlock()
			for _, id := range ids {
				w.abort(id, Expired)
			}
		}
		locked := w.desk() != "Default"
		w.mu.Lock()
		up, down := w.up, w.down
		var pc, pk []byte
		var ids []uint64
		if up != nil {
			ids = append(ids, up.t.ID)
		}
		if down != nil {
			ids = append(ids, down.t.ID)
		}
		was := w.paused.Load()
		if locked && !was {
			w.paused.Store(true)
			w.lockedAt = time.Now()
		}
		long := locked && was && time.Since(w.lockedAt) > w.grace()
		if !locked && was {
			w.paused.Store(false)
			if up != nil {
				up.resuming = true
			}
			pc, pk = w.pendCommit, w.pendClean
			w.pendCommit, w.pendClean = nil, nil
		}
		if long {
			w.pendClean = nil
		}
		w.mu.Unlock()
		switch {
		case locked && !was:
			for _, id := range ids {
				w.Conn.Write(FPaused, append(binary.BigEndian.AppendUint64(nil, id), 1, 0, 0, 0, 0, 0, 0, 0, 0))
			}
		case long:
			for _, id := range ids {
				w.abort(id, LockedTooLong)
			}
		case !locked && was:
			if up != nil {
				w.Conn.Write(FPaused, append(append(binary.BigEndian.AppendUint64(nil, up.t.ID), 0), binary.BigEndian.AppendUint64(nil, up.next)...))
			}
			if down != nil {
				w.Conn.Write(FPaused, append(binary.BigEndian.AppendUint64(nil, down.t.ID), 0, 0, 0, 0, 0, 0, 0, 0, 0))
			}
			if pc != nil {
				w.commit(pc) // the held commit, now that the PC is in use (it checks again)
			}
			if pk != nil {
				w.clean(pk)
			}
		}
	}
}
