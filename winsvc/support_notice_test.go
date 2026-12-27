// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/notice"
)

type fakeNotice struct {
	n     int
	code  chan uint32
	ended chan struct{}
}

func (f *fakeNotice) wait() uint32 {
	select {
	case c := <-f.code:
		return c
	case <-f.ended:
		return 0
	}
}
func (f *fakeNotice) end() { close(f.ended) } // twice would panic

type noticeRig struct {
	t      *testing.T
	k      *noticeKeeper
	shown  chan *fakeNotice
	said   chan string
	n      int
	refuse error
}

func newNoticeRig(t *testing.T) *noticeRig {
	r := &noticeRig{t: t, shown: make(chan *fakeNotice, 10), said: make(chan string, 10)}
	r.k = &noticeKeeper{logf: t.Logf, personEnd: func() { r.said <- "person_end" }, lost: func() { r.said <- "lost" }}
	return r
}

func (r *noticeRig) start() (noticeProc, error) { // under the keeper's lock
	if r.refuse != nil {
		return nil, r.refuse
	}
	r.n++
	f := &fakeNotice{n: r.n, code: make(chan uint32, 1), ended: make(chan struct{})}
	r.shown <- f
	return f, nil
}

func (r *noticeRig) next() *fakeNotice {
	r.t.Helper()
	select {
	case f := <-r.shown:
		return f
	case <-time.After(5 * time.Second):
		r.t.Fatal("no notice is shown")
		return nil
	}
}

func (r *noticeRig) hears(want string) {
	r.t.Helper()
	select {
	case s := <-r.said:
		if s != want {
			r.t.Fatalf("%s, want %s", s, want)
		}
	case <-time.After(5 * time.Second):
		r.t.Fatalf("nothing said, want %s", want)
	}
}

func (r *noticeRig) quiet() {
	r.t.Helper()
	select {
	case s := <-r.said:
		r.t.Fatalf("said %s", s)
	case f := <-r.shown:
		r.t.Fatalf("notice %d is shown", f.n)
	case <-time.After(50 * time.Millisecond):
	}
}

// Closed in Task Manager: shown again three times, then the technician's window has to end. The next
// window counts from the start.
func TestSupportNoticeIsShownAgain(t *testing.T) {
	r := newNoticeRig(t)
	for window := 1; window <= 2; window++ {
		if err := r.k.show(r.start); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			r.next().code <- 1
		}
		last := r.next()
		r.quiet()
		last.code <- 1
		r.hears("lost")
		r.quiet()
		r.k.end() // the worker went, and its pipe with it
	}
}

func TestSupportNoticeEndSession(t *testing.T) {
	for again := 0; again < 2; again++ { // on the first notice, and on one shown again
		r := newNoticeRig(t)
		_ = r.k.show(r.start)
		if again == 1 {
			r.next().code <- 1
		}
		r.next().code <- notice.ExitEnd
		r.hears("person_end")
		r.quiet()
	}
}

// Ended by the service (the window closed, another technician came): not shown again, nothing said.
func TestSupportNoticeEndedByTheService(t *testing.T) {
	r := newNoticeRig(t)
	_ = r.k.show(r.start)
	one := r.next()
	_ = r.k.show(r.start) // a new window
	two := r.next()
	<-one.ended
	r.quiet()
	r.k.end()
	<-two.ended
	r.quiet()
	r.k.end()
}

func TestSupportNoticeThatCannotBeShown(t *testing.T) {
	r := newNoticeRig(t)
	r.refuse = fmt.Errorf("no: %w", errors.New("access denied"))
	if r.k.show(r.start) == nil {
		t.Fatal("no error")
	}
	r.quiet()
	r.refuse = nil
	_ = r.k.show(r.start)
	f := r.next()
	r.k.mu.Lock()
	r.refuse = errors.New("nobody is signed in")
	r.k.mu.Unlock()
	f.code <- 1
	r.hears("lost") // whatever the reason: no notice, no window
	r.quiet()
}
