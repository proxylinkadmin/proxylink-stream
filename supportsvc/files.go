// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"crypto/ed25519"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Files of a support session. They exist only when config.json says so (the person was asked for them) AND
// the grant of a window names them. The rules are package xfer's; here is who is asked and what ends when:
//
//   - ONE files service for the whole support session, not one for each worker. So the person it serves is
//     taken once, at the start, and an unfinished upload that could not be deleted when its window ended is
//     still remembered when the next one opens and when the service ends;
//   - a window that ends has its files ended beside it, never before it: the next window gets its picture at
//     once, and its files when the old window's are deleted;
//   - no answer of Windows to "who is signed in" at the start: no files, and everything else works.

// Files is what package xfer needs of Windows, or of a test.
type Files interface {
	// At: the person is at that Windows session now. It begins at the one Host.Files was given.
	At(session uint32)
	// Person: who is signed in at that session now (a SID); xfer.ErrNoUser: nobody.
	Person() (string, error)
	// StartHelper, StartActor, StartActorFull: xfer.Service's, as that person. With their full rights only where
	// config.json has files_wide: the helper, and the last one.
	StartHelper() (io.ReadCloser, io.WriteCloser, func(), error)
	StartActor(user string) (io.ReadCloser, io.WriteCloser, func(), error)
	StartActorFull(user string) (io.ReadCloser, io.WriteCloser, func(), error)
	// Close ends every process those two started and waits until they are gone, never longer than most.
	// false: one was still there.
	Close(most time.Duration) bool
}

const (
	// filesWait: the most the files of the whole service may take at its end. The support tool gives the
	// service 10 s to stop.
	filesWait = xfer.EndsWait
	// goneWait: and then every process that runs from our folder: the tool deletes it next.
	goneWait = time.Second
)

type files struct {
	h    Files
	svc  *xfer.Service
	srv  atomic.Pointer[svcpipe.Server] // of the newest worker
	logf func(string, ...any)
}

// may: has the first person the screen now, and at which session? Without it nothing of the files is theirs to give: Windows
// still says who is signed in at their session when somebody else has the screen.
func newFiles(h Host, cfg Config, may func() (uint32, bool), logf func(string, ...any)) (*files, error) {
	w, err := h.Files(cfg.Session, cfg.FilesWide, logf)
	if err != nil {
		return nil, err
	}
	w = personOnly{w, may}
	f := &files{h: w, logf: logf}
	who, err := w.Person()
	if err == nil && who == "" {
		err = errors.New("nobody is signed in")
	}
	if err != nil {
		who = "" // the service then serves nobody
		logf("support: no files in this session: Windows did not say who is signed in: %v", err)
	}
	f.svc = &xfer.Service{GrantPub: append(ed25519.PublicKey(nil), cfg.GrantPublic[:]...), Device: streamer.SupportDeviceID(cfg.Support),
		View: f.view, Person: who, User: w.Person, StartHelper: w.StartHelper, StartActor: w.StartActor, WhileLocked: cfg.FilesWide, Logf: logf}
	if cfg.FilesWide {
		f.svc.StartActorFull = w.StartActorFull
	}
	return f, nil
}

// view: the window that is open, from the grant this service checked itself.
func (f *files) view() (xfer.SessionView, bool) {
	srv := f.srv.Load()
	if srv == nil {
		return xfer.SessionView{}, false
	}
	sess, link, rights, live, ok := srv.View()
	return xfer.SessionView{Session: sess, Link: link, Rights: rights, Live: live}, ok
}

// service is nil when f is: a worker without a files pipe.
func (f *files) service() *xfer.Service {
	if f == nil {
		return nil
	}
	return f.svc
}

// serves: srv answers the worker that is started next. Its goroutine never waits for a files end: it also
// reads the worker's word that it let go of the keys, and the next window's grant.
func (f *files) serves(srv *svcpipe.Server) {
	srv.OnSessionEnd = func(bool) { go f.svc.EndWindow() }
	f.srv.Store(srv)
}

// end: the gate shuts now; the rest goes on by itself. Its one word: a rename or a delete was answered.
func (f *files) end() <-chan bool {
	f.svc.Shut()
	done := make(chan bool, 1)
	go func() { done <- f.svc.Close(filesWait) }()
	return done
}

func (f *files) gone() {
	if !f.h.Close(goneWait) {
		f.logf("support: a files process was still there after %s", goneWait)
	}
}
