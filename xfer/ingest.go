// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// Ingest is the server's side of ONE session's file connection (ingest:
// wg0, a local socket to the ProxyLink server, no public port). It takes the page's frames
// (in the product: the `files` data channel, through the edge, which holds
// them in memory only), asks the server to consume the transfer ticket and
// sign the transfer, relays bytes paced at the files' share of the estimate,
// counts every byte and ends a transfer that passes its declared
// size, and relays the PC's answers. It parses NOTHING the PC's helper wrote:
// a listing is relayed as opaque pieces; the end of a transfer comes
// in a fixed binary layout (result word, size, sha256).
//
// Revocation is drop-first: Close marks the session closed under
// the lock every forward holds, so once it returns no page frame is relayed,
// and every later one is dropped unread.
type Ingest struct {
	Conn    FileConn
	Session [16]byte
	Auth    Authority
	Page    PageSink

	mu sync.RWMutex // a forward holds it for reading; Close for writing
	// dmu: held across an upload frame's write instead of
	// mu. The relay writes a frame in slices paced at the files' rate
	// (hundreds of ms at a low rate), and an ack needs mu: held across that
	// write it delayed every ack by up to a frame (the oldest-unacked reading
	// read 80 ms on a 46 ms round trip, and the page's window shut). Close
	// takes dmu before its aborts, and a data write re-checks closed once it
	// holds dmu: no data frame ever follows an abort (the order mu gave).
	dmu     sync.Mutex
	closed  bool
	revoked bool
	xs      map[uint64]*ix
	lim     *Limiter
	Dropped atomic.Uint64 // page frames dropped after close or for nothing active
	Refused atomic.Uint64
	// Bytes: file data relayed, both directions (the controller
	// counts it as sent; see ratectl.UpdateShared). UpBytes: of those, the
	// uploads (relay -> PC, a direction no leg measures: ratectl.UpdateFiles)
	Bytes   atomic.Uint64
	UpBytes atomic.Uint64

	// UpAck (set before Start): called for every upload ack of the
	// PC, with the round trip from when ingest WROTE the frame the ack closes
	// and the bytes it acknowledged; it feeds ratectl.Path, the reading of
	// the relay -> PC direction. Called from the
	// connection's reader; it must not block.
	UpAck  func(at time.Time, rtt time.Duration, bytes int)
	tmu    sync.Mutex
	stamps map[uint64][]stamp // per upload: frames written and not yet acknowledged
	timed  map[uint64]bool    // uploads whose PC acks every frame
}

// perFrameAck: an ack that shows the PC acks every frame
// it wrote (TimeEvery): it moved the upload by at most a few frames
// and is not the last one (the last ack of any PC closes whatever is left,
// however small). An older PC that acks per MiB acks every AckEvery: its acks
// move 1 MiB, and between them the oldest unacknowledged frame ages up to
// 1 MiB / rate (2.8 s at 3 Mbit/s), which would read as seconds of queue and
// cut the target to the floor. Such an upload gives the controller no reading
// at all (no UpAck, no oldest frame): the older pacing rule.
func perFrameAck(prev, off, size uint64) bool {
	return off > prev && off != size && off-prev <= 4*TimeEvery
}

type stamp struct {
	end     uint64 // the offset after the frame
	at      time.Time
	writing bool // still being written (paced slices): no reading of age yet
}

// OldestUnacked: the age of the oldest upload frame written and not
// yet acknowledged; 0 when none is outstanding.
func (g *Ingest) OldestUnacked(now time.Time) time.Duration {
	g.tmu.Lock()
	defer g.tmu.Unlock()
	var oldest time.Time
	for id, st := range g.stamps {
		if !g.timed[id] {
			continue // a PC that does not ack every frame: its oldest frame is no reading
		}
		// a frame still being written is our pacing, not the path
		if len(st) > 0 && !st[0].writing && (oldest.IsZero() || st[0].at.Before(oldest)) {
			oldest = st[0].at
		}
	}
	if oldest.IsZero() {
		return 0
	}
	return now.Sub(oldest)
}

// stampsDrop: forget an upload's stamps (it ended), or those past off (the PC
// resumes from off: what was written past it is sent again).
func (g *Ingest) stampsDrop(id uint64, past bool, off uint64) {
	g.tmu.Lock()
	defer g.tmu.Unlock()
	if !past {
		delete(g.stamps, id)
		delete(g.timed, id)
		return
	}
	st := g.stamps[id]
	i := len(st)
	for i > 0 && st[i-1].end > off {
		i--
	}
	g.stamps[id] = st[:i]
}

// stampsAck: an ack up to off; the round trip of the newest frame it closes,
// and whether this upload's PC acks every frame (perFrame marks it so, for
// the rest of the upload).
func (g *Ingest) stampsAck(id, off uint64, perFrame bool) (time.Time, bool, bool) {
	g.tmu.Lock()
	defer g.tmu.Unlock()
	if perFrame {
		if g.timed == nil {
			g.timed = map[uint64]bool{}
		}
		g.timed[id] = true
	}
	timed := g.timed[id]
	st := g.stamps[id]
	i := 0
	var at time.Time
	for i < len(st) && st[i].end <= off {
		at = st[i].at
		i++
	}
	if i == 0 {
		return time.Time{}, false, timed
	}
	g.stamps[id] = st[i:]
	return at, true, timed
}

// Authority is what ingest asks the ProxyLink server on loopback (with a shared secret).
type Authority interface {
	// Authorize consumes a transfer ticket (atomically) and returns
	// the signed transfer.
	Authorize(ticket string) (wire []byte, t Transfer, err error)
	// Progress: the PC acknowledged this many bytes as written.
	Progress(id, bytes uint64)
	// Done: the end, as the PC said it (size and hash are the PC's word for a
	// download and for every refusal; an upload's hash is the server's own
	// commit).
	Done(id uint64, r Result, size uint64, sha [32]byte)
	// Cleaned: the PC's answer to the clean list, one result per part in
	// the order sent (a part is marked gone only from this).
	Cleaned(session [16]byte, res []Result)
}

// PageSink is what ingest says to the page (in the product: messages on the
// data channel back through the edge).
type PageSink interface {
	Acked(id, off uint64)
	Paused(id uint64, paused bool, off uint64)
	Data(id, off uint64, b []byte)
	Ended(id uint64, r Result, size uint64)
	Listing(seq uint64, r Result, more bool, b []byte)
}

type ix struct {
	t     Transfer
	moved uint64 // bytes relayed (upload: to the PC; download: to the page)
	acked uint64 // upload: written on the PC
}

// Page frame grammar (the `files` channel):
//
//	'S' ticket                       start the transfer the app host issued
//	'D' transfer(8) offset(8) data   an upload's bytes
//	'C' transfer(8) signed commit    the commit signature the app host made
//	'A' transfer(8)                  stop it
//	'L' seq(8) folder(2+) tag(16)    list (relayed; the PC checks the tag)
const (
	PStart  = 'S'
	PData   = 'D'
	PCommit = 'C'
	PAbort  = 'A'
	PList   = 'L'
)

var ErrClosed = errors.New("xfer: the session is closed for files")

// Start binds the connection to the session and reads the PC's frames.
func (g *Ingest) Start() error {
	g.xs = map[uint64]*ix{}
	g.stamps = map[uint64][]stamp{}
	g.lim = NewLimiter(0)
	if err := g.Conn.Write(FHello, g.Session[:]); err != nil {
		return err
	}
	go g.readPC()
	return nil
}

// SetRate: the files' share of the estimate (Split), for both directions.
func (g *Ingest) SetRate(bps int) {
	g.lim.SetRate(bps)
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.closed {
		g.Conn.Write(FRate, binary.BigEndian.AppendUint32(nil, uint32(bps)))
	}
}

// Close: revoked=true is a revoke (the PC deletes an upload's part);
// false is the session ending otherwise.
func (g *Ingest) Close(revoked bool) {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed, g.revoked = true, revoked
	var ups []uint64
	for id, x := range g.xs {
		if x.t.Dir == Up {
			ups = append(ups, id)
		}
	}
	g.mu.Unlock()
	g.dmu.Lock() // a data write in flight ends first (see dmu)
	defer g.dmu.Unlock()
	if revoked {
		for _, id := range ups {
			g.Conn.Write(FAbort, binary.BigEndian.AppendUint64(nil, id))
		}
	}
	g.Conn.Close()
}

// FromPage handles one page frame. It blocks while the files' rate says wait
// (the data channel's back-pressure).
func (g *Ingest) FromPage(ctx context.Context, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	g.mu.RLock()
	closed := g.closed
	g.mu.RUnlock()
	if closed {
		g.Dropped.Add(1) // dropped UNREAD
		return ErrClosed
	}
	switch b[0] {
	case PStart:
		return g.start(string(b[1:]))
	case PData:
		return g.data(ctx, b[1:])
	case PCommit:
		if len(b) < 9 {
			return nil
		}
		return g.forward(FCommit, b[9:])
	case PAbort:
		if len(b) != 9 {
			return nil
		}
		return g.forward(FAbort, b[1:])
	case PList:
		return g.forward(FList, b[1:])
	}
	g.Refused.Add(1)
	return nil
}

func (g *Ingest) forward(typ byte, p []byte) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		g.Dropped.Add(1)
		return ErrClosed
	}
	return g.Conn.Write(typ, p)
}

func (g *Ingest) start(ticket string) error {
	wire, t, err := g.Auth.Authorize(ticket)
	if err != nil {
		g.Refused.Add(1)
		g.Page.Ended(0, NoRight, 0)
		return nil
	}
	if t.Session != g.Session {
		g.Refused.Add(1)
		g.Page.Ended(t.ID, NotThis, 0)
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return ErrClosed
	}
	g.xs[t.ID] = &ix{t: t, moved: t.Offset, acked: t.Offset}
	g.mu.Unlock()
	return g.forward(FTransfer, wire)
}

func (g *Ingest) get(id uint64) *ix {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.xs[id]
}

// data: an upload's bytes from the page: in order, within the window, never
// past the declared size (a byte past it ends the transfer), paced.
func (g *Ingest) data(ctx context.Context, p []byte) error {
	if len(p) <= 16 || len(p)-16 > DataMsg {
		g.Refused.Add(1)
		return nil
	}
	id, off := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:])
	x := g.get(id)
	if x == nil || x.t.Dir != Up {
		g.Dropped.Add(1)
		return nil
	}
	g.mu.Lock()
	moved, acked := x.moved, x.acked
	g.mu.Unlock()
	n := uint64(len(p) - 16)
	if off != moved {
		g.Refused.Add(1) // out of order (or stale after a pause): the page resends from the PC's offset
		return nil
	}
	if moved+n > x.t.Size {
		g.end(id, TooBig, moved)
		g.forward(FAbort, binary.BigEndian.AppendUint64(nil, id))
		return nil
	}
	if moved+n-acked > Window {
		g.Refused.Add(1) // past the window: the page must wait for an ack
		return nil
	}
	if err := g.lim.Wait(ctx, int(n)); err != nil {
		return err
	}
	g.dmu.Lock()
	defer g.dmu.Unlock()
	g.mu.RLock()
	if g.closed {
		g.mu.RUnlock()
		g.Dropped.Add(1)
		return ErrClosed
	}
	if g.xs[id] != x {
		g.mu.RUnlock()
		return nil
	}
	x.moved += n // under the read lock: only this page's goroutine moves an upload
	end := x.moved
	g.mu.RUnlock()
	g.Bytes.Add(n)
	g.UpBytes.Add(n)
	g.tmu.Lock()
	g.stamps[id] = append(g.stamps[id], stamp{end: end, at: time.Now(), writing: true})
	g.tmu.Unlock()
	err := g.Conn.Write(FData, p)
	// the stamp moves to when the write RETURNS: the
	// relay writes a frame in slices paced at the files' rate, and that
	// time is our pacing, not the path (stamped only before, a 16 KiB frame
	// at 160 kbit/s read 800 ms of "queue" and starved the files). Our
	// socket's buffer, the site's queue and the PC stay in it. Stamped
	// before as well: an ack that beats the write's return (a fast local
	// path) still finds its frame and is counted.
	now := time.Now()
	g.tmu.Lock()
	st := g.stamps[id]
	for i := len(st) - 1; i >= 0; i-- {
		if st[i].end == end {
			st[i].at, st[i].writing = now, false
			break
		}
	}
	g.tmu.Unlock()
	return err
}

func (g *Ingest) end(id uint64, r Result, size uint64) {
	g.mu.Lock()
	delete(g.xs, id)
	g.mu.Unlock()
	g.stampsDrop(id, false, 0)
	g.Auth.Done(id, r, size, [32]byte{})
	g.Page.Ended(id, r, size)
}

func (g *Ingest) readPC() {
	defer func() {
		g.mu.Lock()
		g.closed = true
		xs, why := g.xs, SessionEnded
		if g.revoked {
			why = Revoked // the PC deletes the part; nothing is resumable
		}
		g.xs = map[uint64]*ix{}
		g.mu.Unlock()
		for id, x := range xs {
			// a drop: the server's row keeps bytes_done; an upload's part stays on
			// the PC for a resume (or the cleaner after 24 h)
			g.Auth.Done(id, why, x.acked, [32]byte{})
			g.Page.Ended(id, why, x.acked)
		}
	}()
	for {
		typ, p, err := g.Conn.Read()
		if err != nil {
			return
		}
		switch typ {
		case FAck:
			if len(p) != 16 {
				return
			}
			id, off := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:])
			now := time.Now()
			g.mu.Lock()
			x := g.xs[id]
			var prev, size uint64
			moved := false
			if x != nil && off >= x.acked && off <= x.moved {
				prev, size, moved = x.acked, x.t.Size, off > x.acked
				x.acked = off
			}
			g.mu.Unlock()
			if x != nil && moved {
				if at, ok, timed := g.stampsAck(id, off, perFrameAck(prev, off, size)); ok && timed && g.UpAck != nil {
					g.UpAck(now, now.Sub(at), int(off-prev))
				}
			}
			if x != nil {
				// the app host hears a moving upload per AckEvery (per-frame acks:
				// the PC acks every frame for the timing; the server's row need
				// not), everything else as before
				if !moved || off/AckEvery != prev/AckEvery || off == size {
					g.Auth.Progress(id, off)
				}
				g.Page.Acked(id, off)
			}
		case FPaused:
			if len(p) != 17 {
				return
			}
			id, paused, off := binary.BigEndian.Uint64(p), p[8] == 1, binary.BigEndian.Uint64(p[9:])
			g.mu.Lock()
			x := g.xs[id]
			resumed := false
			if x != nil && !paused && x.t.Dir == Up && off >= x.acked && off <= x.moved {
				x.moved = off // resume from where the PC is
				resumed = true
			}
			g.mu.Unlock()
			if resumed {
				g.stampsDrop(id, true, off)
			}
			if x != nil {
				g.Page.Paused(id, paused, off)
			}
		case FDown:
			if len(p) <= 16 || len(p)-16 > DataMsg {
				return
			}
			id, off := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:])
			x := g.get(id)
			if x == nil || x.t.Dir != Down {
				continue
			}
			n := uint64(len(p) - 16)
			g.mu.Lock()
			bad := off != x.moved || x.moved+n > x.t.Size
			if !bad {
				x.moved += n
				g.Bytes.Add(n)
			}
			moved := x.moved
			g.mu.Unlock()
			if bad {
				g.forward(FAbort, binary.BigEndian.AppendUint64(nil, id))
				g.end(id, TooBig, off)
				continue
			}
			g.Page.Data(id, off, p[16:])
			g.forward(FWindow, append(binary.BigEndian.AppendUint64(nil, id), binary.BigEndian.AppendUint64(nil, moved)...))
		case FEnd:
			if len(p) != EndLen {
				return
			}
			id, r, size := binary.BigEndian.Uint64(p), Result(p[8]), binary.BigEndian.Uint64(p[9:])
			var sha [32]byte
			copy(sha[:], p[17:])
			if !r.Valid() {
				r = BadFrame
			}
			g.mu.Lock()
			x := g.xs[id]
			delete(g.xs, id)
			g.mu.Unlock()
			g.stampsDrop(id, false, 0)
			if x == nil && id != 0 {
				continue
			}
			if x != nil && x.t.Dir == Down && r == OK && (size != x.t.Size || x.moved != size) {
				r = SizeChanged // the PC says done, but ingest did not relay that many bytes
			}
			g.Auth.Done(id, r, size, sha)
			g.Page.Ended(id, r, size)
		case FCleaned:
			// fixed layout: n(1) then n result bytes of the closed list
			if len(p) < 1 || int(p[0]) != len(p)-1 || len(p)-1 > MaxClean {
				return
			}
			res := make([]Result, 0, len(p)-1)
			for _, b := range p[1:] {
				if !Result(b).Valid() {
					return
				}
				res = append(res, Result(b))
			}
			g.Auth.Cleaned(g.Session, res)
		case FListing:
			if len(p) < 10 {
				return
			}
			g.Page.Listing(binary.BigEndian.Uint64(p), Result(p[8]), p[9] == 1, p[10:])
		default:
			return
		}
	}
}

// Active: is a transfer of this session running (the relay shares the
// estimate between the picture and files only while one is).
func (g *Ingest) Active() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return !g.closed && len(g.xs) > 0
}

// Closed: the file connection ended (by Close or by the PC).
func (g *Ingest) Closed() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.closed
}

// SendClean hands the PC the server's signed clean list (the parts of
// drops older than 24 hours, never resumed). The worker and the service check
// its signature; ingest only relays it.
func (g *Ingest) SendClean(wire []byte) error { return g.forward(FClean, wire) }
