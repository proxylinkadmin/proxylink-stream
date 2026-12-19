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
// (500 ms, doubling to 5 s).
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
	// filesEndWait: how long run waits for the files worker's last abort
	// before it tells the service the session ended.
	filesEndWait = 20 * time.Second
)

// FilesStats: what this session's files connection did (in the PC's stats).
type FilesStats struct {
	Dials     uint64 `json:"dials"`
	Connected uint64 `json:"connected"`
	Ended     uint64 `json:"ended"`
	LastEnd   string `json:"last_end,omitempty"`
	// LockWord: the files gate's last word (Default, session-locked,
	// session-lock-unknown, or another desktop's name), as the worker read it
	// (the capture's "desktop" is not this word)
	LockWord string `json:"lock_word,omitempty"`
}

type filesCounters struct {
	dials, connected, ended atomic.Uint64
	last                    atomic.Value // string
	lockWord                atomic.Value // string: filesDesktop's last answer
}

func (x *sess) filesWanted() bool {
	return x.a.cfg.Files != nil && x.gs.rightsNow().FilesUsable()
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

func (x *sess) filesLive() bool { return time.Now().Before(x.gs.deadline()) }

func (x *sess) filesDesktop() string {
	w := "Default"
	if d := x.a.cfg.FilesDesktop; d != nil {
		w = d()
	}
	x.fc.lockWord.Store(trim(w, 64))
	return w
}

func (x *sess) filesLoop() {
	defer close(x.filesDone)
	wait := filesBackoffMin
	for x.ctx.Err() == nil {
		x.fc.dials.Add(1)
		err := x.filesOnce()
		x.fc.ended.Add(1)
		if err != nil {
			x.fc.last.Store(trim(err.Error(), 120))
		}
		if x.ctx.Err() != nil {
			return
		}
		x.a.logf("session %x: files connection: %v; again in %s", x.start.Session[:4], err, wait)
		select {
		case <-x.ctx.Done():
			return
		case <-time.After(wait):
		}
		if wait *= 2; wait > filesBackoffMax {
			wait = filesBackoffMax
		}
	}
}

func (x *sess) filesOnce() error {
	cfg := x.a.cfg
	c, err := cfg.Dial(x.ctx, cfg.Server.String())
	if err != nil {
		return err
	}
	fc, err := pcctl.ConnectFiles(c, cfg.Device, cfg.Priv, cfg.RelayPub)
	if err != nil {
		c.Close()
		return err
	}
	x.fc.connected.Add(1)
	fc.SetDeadAfter(filesDead)
	w := &xfer.Worker{Conn: fc, Svc: cfg.Files, GrantPub: cfg.GrantPub, Device: cfg.Device, Link: x.start.Link,
		Session: x.start.Session, Rights: x.gs.rightsNow(), InputKey: x.key, ListSeq: &x.listSeq, Live: x.filesLive, Desktop: x.filesDesktop,
		LockGrace: cfg.FilesLockGrace, Logf: x.a.logf}
	wctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-stop:
		case <-x.ctx.Done():
			if revokeCause(context.Cause(x.ctx)) {
				w.Stop() // the part is deleted
			}
			cancel()
		}
	}()
	return w.Run(wctx)
}

func (x *sess) filesStats() *FilesStats {
	if !x.filesWanted() {
		return nil
	}
	st := &FilesStats{Dials: x.fc.dials.Load(), Connected: x.fc.connected.Load(), Ended: x.fc.ended.Load()}
	if s, ok := x.fc.last.Load().(string); ok {
		st.LastEnd = s
	}
	if w, ok := x.fc.lockWord.Load().(string); ok {
		st.LockWord = w
	}
	return st
}
