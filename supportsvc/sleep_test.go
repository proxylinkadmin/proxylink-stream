// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// sleeps: the PC is off or asleep for d. Windows may say so, and may not.
func (r *run) sleeps(d time.Duration, says bool) {
	r.set(func(h *fakeHost) { h.wall, h.mono, h.slept = h.wall.Add(d), h.mono+d, h.slept+d })
	if says {
		r.says()
	}
}

func (r *run) says() {
	select {
	case r.h.power <- struct{}{}:
	default:
	}
}

// alone: the first person signed out, the tool is gone, and the session goes on at Windows' sign-in screen.
func alone(t *testing.T) (*run, *fakeWorker) {
	r := start(t, atThePC())
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.signsOut(true)
	r.has(1, nobody)
	w, _ = r.goesOn(w)
	return r, w
}

// over: it ended because of the sleep, started no worker after n, and left nothing.
func (r *run) over(n int) {
	r.t.Helper()
	r.ends(ExitStopped)
	if !strings.Contains(r.h.log(), "switched off or slept (") {
		r.t.Fatalf("it ended for another reason\n%s", r.h.log())
	}
	if r.h.started() != n {
		r.t.Fatalf("%d workers, want %d", r.h.started(), n)
	}
	for _, w := range r.h.workers {
		if !w.dead() {
			r.t.Fatal("a worker lives")
		}
	}
	if r.h.left == nil || len(r.h.left.there()) != 0 {
		r.t.Fatal("something is left")
	}
}

func TestOffMeansOverWithoutTheTool(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(r *run)
	}{
		{"Windows says that it goes to sleep", func(r *run) { r.says() }},
		{"Windows says nothing, the clocks do", func(r *run) { r.sleeps(8*time.Hour, false) }},
		{"a short sleep", func(r *run) { r.sleeps(2*time.Second, false) }},
		{"both", func(r *run) { r.sleeps(time.Minute, true) }},
		{"somebody else is signed in when it wakes", func(r *run) {
			r.set(func(h *fakeHost) {
				h.console, h.signedIn[2] = 2, fakeSignIn{'a', true}
				h.wall, h.mono, h.slept = h.wall.Add(time.Minute), h.mono+time.Minute, h.slept+time.Minute
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, _ := alone(t)
			n := r.h.started()
			c.do(r)
			r.over(n)
		})
	}
}

// The person is signed in and the tool is open: a PC that slept goes on, and a later sign-out is one like any other.
func TestASleepBesideTheToolEndsNothing(t *testing.T) {
	r := start(t, atThePC())
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.says()
	r.sleeps(2*time.Minute, true)
	if code, _, ended := r.pass(5 * time.Second); ended || w.dead() {
		t.Fatalf("ended with %d\n%s", code, r.h.log())
	}
	r.signsOut(true)
	r.has(1, nobody)
	r.goesOn(w)
	if _, _, ended := r.pass(time.Minute); ended {
		t.Fatal("the sleep before the sign-out ended it")
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// "Shut down": Windows signs the person out and sleeps before it has ended the tool.
func TestASleepInTheMiddleOfTheSignOut(t *testing.T) {
	r := start(t, atThePC())
	w := r.worker()
	w.say(svcpipe.LinkUp | svcpipe.LinkReady)
	r.set(func(h *fakeHost) { h.signedOut = true })
	r.sleeps(time.Minute, false)
	if code, ended := r.look(); ended {
		t.Fatalf("ended with %d before the tool did", code)
	}
	n := r.h.started()
	close(r.h.parentDone)
	r.over(n)
}

// The PC sleeps in the middle of a look, also in the one that would start the next worker.
func TestNoWorkerStartsAfterASleepInTheMiddleOfALook(t *testing.T) {
	for k := 0; k < 5; k++ {
		t.Run(fmt.Sprint(k), func(t *testing.T) {
			t.Parallel()
			r := start(t, atThePC())
			w := r.worker()
			w.say(svcpipe.LinkUp | svcpipe.LinkReady)
			r.signsOut(true)
			r.has(1, nobody)
			if _, _, ended := r.pass(time.Duration(k) * time.Second); ended {
				t.Fatal("ended too early")
			}
			n := r.h.started()
			r.set(func(h *fakeHost) { h.dozes = true })
			if code, _, ended := r.pass(time.Second); !ended || code != ExitStopped {
				t.Fatalf("ended %v with %d", ended, code)
			}
			if r.h.started() != n {
				t.Fatalf("%d workers, want %d", r.h.started(), n)
			}
		})
	}
}

// A worker that is connected says to our server that it is over.
func TestOffIsSaidToOurServer(t *testing.T) {
	r, w := alone(t)
	in, _ := io.Pipe()
	out, toService := io.Pipe()
	go w.srv.Serve(in, toService)
	said := make(chan bool, 1)
	go func() {
		var all []byte
		b := make([]byte, 256)
		for {
			n, err := out.Read(b)
			all = append(all, b[:n]...)
			if strings.Contains(string(all), Why(ExitStopped)) {
				said <- true
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for i := 0; i < 500 && !w.srv.Leave(); i++ { // served by now?
		time.Sleep(2 * time.Millisecond)
	}
	r.sleeps(time.Minute, false)
	r.over(r.h.started())
	select {
	case <-said:
	case <-time.After(5 * time.Second):
		t.Fatal("our server was not told")
	}
}

// The two clocks are not read in the same moment.
func TestClocksThatDifferALittleAreNoSleep(t *testing.T) {
	r, w := alone(t)
	for i := 0; i < 20; i++ {
		r.set(func(h *fakeHost) { h.slept = time.Duration(i%2) * 100 * time.Millisecond })
		if code, _, ended := r.pass(time.Second); ended {
			t.Fatalf("ended with %d\n%s", code, r.h.log())
		}
	}
	if w.dead() {
		t.Fatal("the picture was stopped")
	}
	close(r.stop)
	r.ends(ExitStopped)
}
