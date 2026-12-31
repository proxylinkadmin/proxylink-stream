// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Files on the PC (part 2): a session whose VERIFIED grant names files, in a
// worker that has a files pipe to the service, opens its own second TCP
// connection to the server it dialled (pcctl mode F: the same mutual proof,
// its own transcript) once the server said go, and serves it with
// xfer.Worker. Every frame is checked by the worker and again by the service;
// the worker refuses a connection whose first frame names any other
// session. A connection that drops while the session lasts is dialled again
// (500 ms, doubling to 5 s). A connection the server closed before it named
// the session (it was not paired: the page closed its files channel, which
// for the product's ingest is for the rest of the session, or the session
// was not running yet) is dialled again more slowly, doubling up to 30 s: each
// such dial costs the server a handshake and counts against the tunnel's
// reconnect allowance there.
//
// How the session ends decides an upload's part (by a TYPED cause,
// never by the text of an error): a rights change, a renew the worker
// refused, or a server Stop that carries pcctl.StopRevoked is a revoke (the
// part is DELETED: Worker.Stop, then the service's End(revoke) deletes what
// is still active whatever the order); a plain stop or a lost control
// connection is a drop (the part is kept for a resume). A grant that runs
// out is handled inside the worker: an active transfer is aborted and its
// part deleted (Worker.watchDesktop's expiry check).

const (
	// filesDead: the relay says the file rate every 100 ms, so 15 s of
	// silence is a dead connection.
	filesDead       = 15 * time.Second
	filesBackoffMin = 500 * time.Millisecond
	filesBackoffMax = 5 * time.Second
	// filesUnpairedMax: the longest wait after a connection the server never
	// paired (no Hello).
	filesUnpairedMax = 30 * time.Second
	// filesEndWait: how long run waits for the files worker's last abort
	// before it tells the service the session ended.
	filesEndWait = 20 * time.Second
	// ... in a support session, whose service deletes what is unfinished at every end by itself: a new
	// window does not wait long for the old one's files.
	filesEndWaitSupport = 2 * time.Second
)

// FilesStats: what this session's files connection did (in the PC's stats).
type FilesStats struct {
	Dials     uint64 `json:"dials"`
	Connected uint64 `json:"connected"`
	Ended     uint64 `json:"ended"`
	// Unpaired: connections the server closed before it named the session.
	Unpaired uint64 `json:"unpaired,omitempty"`
	LastEnd  string `json:"last_end,omitempty"`
	// LockWord: the files gate's last word (Default, session-locked,
	// session-lock-unknown, or another desktop's name), as the worker read it
	// (the capture's "desktop" is not this word)
	LockWord string `json:"lock_word,omitempty"`
}

type filesCounters struct {
	dials, connected, ended, unpaired atomic.Uint64
	last                              atomic.Value // string
	lockWord                          atomic.Value // string: filesDesktop's last answer
}

func (x *sess) filesEndWait() time.Duration {
	if x.a.cfg.Support != nil {
		return filesEndWaitSupport
	}
	return filesEndWait
}

func (s *seat) filesWanted() bool {
	return s.x.a.cfg.Files != nil && s.gs.rightsNow().FilesUsable()
}

// revokeErr marks a session end as a revoke.
type revokeErr struct{ err error }

func (e revokeErr) Error() string { return e.err.Error() }
func (e revokeErr) Unwrap() error { return e.err }

// asRevoke: err, typed as a revoke.
func asRevoke(err error) error { return revokeErr{err} }

// revokeCause: a session end that must delete an upload's part. Typed only:
// a revokeErr, or grant.ErrRightsChanged (a renew with other rights).
func revokeCause(err error) bool {
	var r revokeErr
	return errors.As(err, &r) || errors.Is(err, grant.ErrRightsChanged)
}

func (s *seat) filesLive() bool { return time.Now().Before(s.gs.deadline()) }

func (x *sess) filesDesktop() string {
	w := "Default"
	if d := x.a.cfg.FilesDesktop; d != nil {
		w = d()
	}
	x.fc.lockWord.Store(trim(w, 64))
	return w
}

func (s *seat) filesLoop(ctx context.Context) {
	x := s.x
	wait := filesBackoffMin
	unpaired := time.Duration(0)
	for ctx.Err() == nil {
		x.fc.dials.Add(1)
		named, err := s.filesOnce(ctx)
		x.fc.ended.Add(1)
		if err != nil {
			x.fc.last.Store(trim(err.Error(), 120))
		}
		if ctx.Err() != nil {
			return
		}
		if named {
			unpaired = 0
		} else {
			x.fc.unpaired.Add(1)
			if unpaired == 0 {
				unpaired = filesBackoffMin
			} else if unpaired *= 2; unpaired > filesUnpairedMax {
				unpaired = filesUnpairedMax
			}
		}
		next := wait
		if unpaired > next {
			next = unpaired
		}
		x.a.logf("session %x: files connection: %v; again in %s", s.session[:4], err, next)
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
		if wait *= 2; wait > filesBackoffMax {
			wait = filesBackoffMax
		}
	}
}

// filesOnce: one files connection, until it ends. named: the server paired it
// with this session (its Hello came).
func (s *seat) filesOnce(ctx context.Context) (named bool, err error) {
	x := s.x
	cfg := x.a.cfg
	c, err := cfg.Dial(ctx, cfg.Server.String())
	if err != nil {
		return false, err
	}
	fc, err := pcctl.ConnectFiles(c, cfg.Device, cfg.Priv, cfg.RelayPub)
	if err != nil {
		c.Close()
		return false, err
	}
	x.fc.connected.Add(1)
	fc.SetDeadAfter(filesDead)
	// Link: the link the verified START grant named (s.link). In the product the server's Start
	// names none (0), and every transfer the ProxyLink server signs names the service's id.
	w := &xfer.Worker{Conn: fc, Svc: cfg.Files, GrantPub: cfg.GrantPub, Device: cfg.Device, Link: s.link,
		Session: s.session, Rights: s.gs.rightsNow(), InputKey: s.key, ListSeq: s.listSeq, Spent: s.filesSpent, Live: s.filesLive, Desktop: x.filesDesktop,
		Held: s.inputHeld.Load, Copy: s.mayCopy, Shown: x.sentFrames, LockGrace: cfg.FilesLockGrace, Logf: x.a.logf}
	wctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-stop:
		case <-ctx.Done():
			if revokeCause(context.Cause(ctx)) {
				w.Stop() // the part is deleted
			}
			cancel()
		}
	}()
	err = w.Run(wctx)
	return w.Named(), err
}

func (x *sess) filesStats() *FilesStats {
	if !x.first().filesWanted() && x.fc.dials.Load() == 0 {
		return nil
	}
	st := &FilesStats{Dials: x.fc.dials.Load(), Connected: x.fc.connected.Load(), Ended: x.fc.ended.Load(), Unpaired: x.fc.unpaired.Load()}
	if s, ok := x.fc.last.Load().(string); ok {
		st.LastEnd = s
	}
	if w, ok := x.fc.lockWord.Load().(string); ok {
		st.LockWord = w
	}
	return st
}
