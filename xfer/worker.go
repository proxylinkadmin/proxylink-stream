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
// at a time, an answer with the id it sent, within Wait (a write, an abort, a
// download's end; 0 = 15 s) or SlowWait (a transfer's open, a listing, a read,
// a clean; 0 = the service's DefaultSlowWait + 15 s); a commit gets SlowWait
// plus the final hash of ITS file at FinishRate. Each is longer
// than the service's own wait for the helper, so the service's answer (its
// helper_failed included) is the one the worker reads.
//
// A rename or a delete (TAct) goes beside them: its answer is found by its id
// whenever it comes, so a slow one holds up nothing.
type Client struct {
	Wait     time.Duration
	SlowWait time.Duration
	mu       sync.Mutex
	w        io.Writer
	wmu      sync.Mutex // one frame on the pipe at a time
	ans      chan []byte
	amu      sync.Mutex
	acts     map[uint32]chan []byte // the TActs and TCopieds without an answer yet
	dead     chan struct{}
	Dropped  atomic.Uint64
}

func NewClient(r io.Reader, w io.Writer) *Client {
	c := &Client{w: w, ans: make(chan []byte, 2), dead: make(chan struct{}), acts: map[uint32]chan []byte{}}
	go func() {
		defer close(c.dead)
		for {
			typ, p, err := readPipe(r, ListBudget+5)
			if err != nil || typ != TAnswer || len(p) < 5 {
				return
			}
			c.amu.Lock()
			act := c.acts[binary.BigEndian.Uint32(p)]
			delete(c.acts, binary.BigEndian.Uint32(p))
			c.amu.Unlock()
			if act != nil {
				act <- p[4:]
				continue
			}
			select {
			case c.ans <- p:
			default:
			}
		}
	}()
	return c
}

func (c *Client) waitFor(typ byte, p []byte) time.Duration {
	fast := c.Wait
	if fast <= 0 {
		fast = 15 * time.Second // the service's own helper waits are 2 x 5 s
	}
	slow := c.SlowWait
	if slow <= 0 {
		slow = DefaultSlowWait + 15*time.Second
	}
	switch typ {
	case TTransfer, TList, TRead, TClean, TMkdir:
		return max(slow, fast)
	case TCommit:
		size := uint64(MaxCap)
		if len(p) == CommitLen {
			size = min(size, binary.BigEndian.Uint64(p[24:])) // Commit.Size
		}
		return max(slow, fast) + time.Duration(size/FinishRate)*time.Second
	}
	return fast
}

func (c *Client) write(typ byte, id uint32, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writePipe(c.w, typ, append(binary.BigEndian.AppendUint32(nil, id), p...))
}

// actMargin: what the worker waits longer for an action than the service does.
const actMargin = 8 * time.Second

// copiedAnswer: the worker's wait for a TCopied, longer than the service's (copied.go, CopyReadWait).
const copiedAnswer = 20 * time.Second

// act: a rename or a delete. Once its frame was begun the service may have it, so
// everything but its answer is helper_failed. The service starts nothing held for
// longer than ActionHoldMax and answers within ActionRunMax of the start.
func (c *Client) act(p []byte) Result {
	if len(p) < 4 {
		return HelperFailed
	}
	held := time.Duration(binary.BigEndian.Uint32(p)) * time.Millisecond
	r, _ := c.beside(TAct, p, max(ActionHoldMax-held, 0)+ActionRunMax+actMargin)
	return r
}

// beside: a request whose answer may come while others are asked and answered.
func (c *Client) beside(typ byte, p []byte, most time.Duration) (Result, []byte) {
	id, got := newID(), make(chan []byte, 1)
	c.amu.Lock()
	c.acts[id] = got
	c.amu.Unlock()
	defer func() {
		c.amu.Lock()
		delete(c.acts, id)
		c.amu.Unlock()
	}()
	if c.write(typ, id, p) != nil {
		return HelperFailed, nil
	}
	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case a := <-got:
		return Result(a[0]), a[1:]
	case <-c.dead:
	case <-t.C:
	}
	return HelperFailed, nil
}

func (c *Client) Ask(typ byte, p []byte) (Result, []byte) {
	switch typ {
	case TAct:
		return c.act(p), nil
	case TCopied:
		return c.beside(typ, p, copiedAnswer)
	}
	came := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if typ == TMkdir && len(p) >= 4 {
		addHeld(p, time.Since(came)) // it waited here for the request before
	}
	id := newID()
	if c.write(typ, id, p) != nil {
		return Busy, nil
	}
	t := time.NewTimer(c.waitFor(typ, p))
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
	// Spent: the transfer ids of the SESSION, for the same reason: an id refused
	// on one files connection (locked, expired) must not act on the next one
	// (gate.go). nil: the worker's own.
	Spent *SpentIDs
	// Live: the session's grant has not run out (the worker's own check).
	Live func() bool
	// Desktop: the input desktop's name ("Default" while in use). nil: always.
	Desktop func() string
	// Held: the input hold is on (the way back from a
	// secure desktop, until the click that ends it). A write (an upload or a
	// make-folder) is not STARTED while it is: answered waiting_for_click
	// (its own word), which
	// the page's batch takes as "pause and ask again", never "not sent". nil:
	// never held.
	Held func() bool
	// Copy: the input loop's word about what was copied on this PC (copied.go). It knows the hold and the copy key.
	// nil: nothing of a copy is given.
	Copy func(CopyAsk) CopyMay
	// Shown: this session's first frame was
	// handed to the pacer. Before it no write (an upload or a make-folder)
	// is started: a new session does not inherit the previous one's hold, so
	// a request must never land in a session no picture of which went out.
	// Answered locked (a pause). Listing and downloads read and are not
	// gated. nil: always shown.
	Shown     func() bool
	LockGrace time.Duration // 0 = 2 minutes
	Logf      func(string, ...any)
	// ackStep: bytes between upload acks (0 = TimeEvery). Tests only: a PC
	// older PCs acked every AckEvery.
	ackStep uint64

	mu   sync.Mutex
	up   *wUp
	down *wDown
	// acting: a rename or a delete was handed over and has no answer yet. It
	// takes the up slot, but it is not w.up: nothing that ends an upload
	// (watchDesktop, data, abort, finish) may end it with a word of its own.
	acting bool
	copies copyTurn // copied.go
	lim    *Limiter
	// A commit or a clean that arrived while the PC was locked waits
	// here for the unlock (a commit is aborted at the grace with its part)
	pendCommit []byte
	pendClean  []byte
	paused     atomic.Bool
	lockedAt   time.Time
	revoked    atomic.Bool
	named      atomic.Bool

	Counts struct {
		Refused, BadMAC, DroppedWhilePaused, Started, HeldWhileLocked uint64
		// Folders: make-folder transfers answered (Dir 3)
		Folders uint64
		// Actions: renames and deletes answered
		Actions uint64
		// BeforePicture: writes answered locked because this session had
		// sent no frame yet
		BeforePicture uint64
		// HeldForBytes: commits that came before the last byte was written
		// and waited for it
		HeldForBytes uint64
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
	if w.Spent == nil {
		w.Spent = &SpentIDs{}
	}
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
	w.named.Store(true)
	// Frames are taken off the connection while an earlier one is worked on, and
	// their time noted: how long an action was held decides whether it starts. frameQueue bounds what is kept.
	frames := make(chan wFrame, frameQueue)
	var readErr error // read only after frames is closed
	go func() {
		defer close(frames)
		var full queueFull
		for {
			typ, p, err := w.Conn.Read()
			if err != nil {
				readErr = err
				return
			}
			f := wFrame{typ, p, full.came(time.Now())}
			select {
			case frames <- f:
				continue
			default:
			}
			began := time.Now()
			select {
			case frames <- f:
				full.waited(began, time.Now())
			case <-ctx.Done():
				readErr = ctx.Err()
				return
			}
		}
	}()
	for f := range frames {
		if w.revoked.Load() || ctx.Err() != nil {
			return errors.New("xfer: the session's files ended") // what is still queued is not done
		}
		if err := w.frame(ctx, f); err != nil {
			return err
		}
	}
	return readErr
}

// frameQueue: a whole window of data frames and the small ones between them.
const frameQueue = Window/DataMsg + 64

type wFrame struct {
	typ  byte
	p    []byte
	came time.Time // off the connection
}

// queueFull: while the queue is full nobody reads the connection, and a frame can
// lie in the socket for as long. How long is not known, so it is taken to have come
// when the reader began to wait: an action is then refused (busy) rather than
// started late. That holds until the reader has read for queueClear without
// waiting: by then everything that lay there has been read. The reader's alone.
type queueFull struct{ since, until time.Time }

const queueClear = 2 * time.Second

func (q *queueFull) waited(from, to time.Time) {
	if q.since.IsZero() {
		q.since = from
	}
	q.until = to
}

// came: when the frame read at now came, at the earliest.
func (q *queueFull) came(now time.Time) time.Time {
	if !q.since.IsZero() && now.Sub(q.until) >= queueClear {
		q.since = time.Time{}
	}
	if q.since.IsZero() {
		return now
	}
	return q.since
}

// Named: the server named this session on the connection (its Hello came). A connection the
// server closed before that was never paired with the session (the caller redials more slowly).
func (w *Worker) Named() bool { return w.named.Load() }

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

func (w *Worker) frame(ctx context.Context, f wFrame) error {
	p := f.p
	switch f.typ {
	case FTransfer:
		w.transfer(ctx, p, f.came)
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

func (w *Worker) slotFree(dir byte) Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	if dir != Down && (w.up != nil || w.acting) || dir == Down && w.down != nil {
		return Busy
	}
	return OK
}

// mayStart: the desktop, this session's first picture and the hold.
func (w *Worker) mayStart(dir byte) Result {
	if w.desk() != "Default" { // not while locked, at sign-in or on a UAC prompt
		return Locked
	}
	if dir != Down && w.Shown != nil && !w.Shown() { // nor before this session's first picture went out
		w.mu.Lock()
		w.Counts.BeforePicture++
		w.mu.Unlock()
		return Locked
	}
	if dir != Down && w.Held != nil && w.Held() { // nor in the hold after a secure desktop
		return WaitingForClick
	}
	return OK
}

// transfer: came is when its frame came off the connection.
func (w *Worker) transfer(ctx context.Context, p []byte, came time.Time) {
	t, err := ParseTransfer(w.GrantPub, p)
	if err != nil {
		if errors.Is(err, ErrAuth) {
			w.refuse(0, BadAuth)
		} else {
			w.refuse(0, BadFrame)
		}
		return
	}
	// the id first, then what can change with time (gate.go)
	if r := deliver(w.Spent, t, sameAnswer(t, w.Device, w.Link, w.Session),
		w.ok,
		func() Result { return pasteAllowed(t, w.Rights) },
		func() Result { return copiedAllowed(t, w.Rights) },
		func() Result { return w.slotFree(t.Dir) },
		func() Result { return w.mayStart(t.Dir) },
		func() Result { return w.mayFetch(t) },
		func() Result { return heldTooLong(t.Dir, came) }); r != OK {
		w.refuse(t.ID, r)
		return
	}
	if isAct(t.Dir) {
		w.mu.Lock()
		w.acting = true
		w.mu.Unlock()
		go w.act(t, p, came)
		return
	}
	if t.Dir == MakeFolder {
		// one end, no data, no window: the service answers for the helper and
		// nothing stays open (the frame loop waits for it, so no other upload
		// starts meanwhile: the up slot)
		r, _ := w.Svc.Ask(TMkdir, withHeld(came, p))
		w.mu.Lock()
		w.Counts.Folders++
		w.mu.Unlock()
		w.Conn.Write(FEnd, endFrame(t.ID, r, 0, nil))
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

// act: a rename or a delete, handed over beside the frame loop. Its end is the
// answer of the process that did it, whatever became of the session meanwhile.
func (w *Worker) act(t Transfer, p []byte, came time.Time) {
	r, _ := w.Svc.Ask(TAct, withHeld(came, p))
	w.mu.Lock()
	w.acting = false
	w.Counts.Actions++
	w.mu.Unlock()
	w.Conn.Write(FEnd, endFrame(t.ID, r, 0, nil))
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
	var held []byte
	if next == u.t.Size && w.pendCommit != nil && !w.paused.Load() {
		held, w.pendCommit = w.pendCommit, nil
	}
	w.mu.Unlock()
	if ack {
		w.Conn.Write(FAck, append(binary.BigEndian.AppendUint64(nil, id), binary.BigEndian.AppendUint64(nil, next)...))
	}
	if held != nil {
		w.commit(held) // the commit that came before the last byte (it checks again)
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
	if u != nil && u.t.ID == c.ID && c.Size == u.t.Size && next < u.t.Size {
		// A commit for the declared size that came before every byte was
		// written (a page that commits when it has SENT the last byte, while
		// a pause made the PC drop some and ingest sends them again from the
		// PC's offset): it waits for the last byte (data), instead of ending
		// the upload size_changed and deleting its part. The checks are the
		// same when it runs.
		w.pendCommit = append([]byte(nil), p...)
		w.Counts.HeldForBytes++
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
	fetch := w.fetches(d.t)
	for off < d.t.Size {
		for {
			if r := fetch.may(); r != OK {
				w.abort(d.t.ID, r) // ended, not paused: until the click nobody has seen this desktop
				return
			}
			if !w.paused.Load() && off-d.acked.Load() < Window {
				break
			}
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
		if r := fetch.may(); r != OK {
			w.abort(d.t.ID, r)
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
	if w.askedCopied(seq, folder, reply) {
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
		if down != nil && !isCopied(down.t) { // that one ends by itself (pump)
			ids = append(ids, down.t.ID)
		} else {
			down = nil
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
