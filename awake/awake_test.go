// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package awake

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fake struct {
	mu        sync.Mutex
	is        State
	wakes     int
	wakeWorks bool
	held      int
	refuse    bool
}

func (f *fake) state() State { f.mu.Lock(); defer f.mu.Unlock(); return f.is }
func (f *fake) set(s State)  { f.mu.Lock(); f.is = s; f.mu.Unlock() }
func (f *fake) woken() int   { f.mu.Lock(); defer f.mu.Unlock(); return f.wakes }
func (f *fake) wake() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wakes++
	if f.wakeWorks {
		f.is = On
	}
	return nil
}
func (f *fake) keepOn() (func(), error) {
	if f.refuse {
		return nil, errors.New("no")
	}
	f.mu.Lock()
	f.held++
	f.mu.Unlock()
	return func() { f.mu.Lock(); f.held--; f.mu.Unlock() }, nil
}

type lines struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lines) logf(f string, a ...any) { l.mu.Lock(); fmt.Fprintf(&l.b, f+"\n", a...); l.mu.Unlock() }
func (l *lines) String() string          { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

var short = times{first: 20 * time.Millisecond, wait: 30 * time.Millisecond, every: time.Hour}

func TestADisplayThatIsOffIsWokenHeldAndLetGo(t *testing.T) {
	d, l := &fake{is: Off, wakeWorks: true}, &lines{}
	letGo := hold(d, l.logf, l.logf, func() error { t.Error("nudged without need"); return nil }, short)
	if d.state() != On || d.held != 1 || !strings.Contains(l.String(), "woken by resetting") {
		t.Fatalf("%v, held %d, %s", d.state(), d.held, l)
	}
	letGo()
	letGo()
	if d.held != 0 {
		t.Fatalf("held %d after the session", d.held)
	}
}

func TestTheMouseMessageIsTheSecondWay(t *testing.T) {
	d, l := &fake{is: Off}, &lines{}
	hold(d, l.logf, l.logf, func() error { d.set(On); return nil }, short)()
	if d.wakes != 1 || !strings.Contains(l.String(), "mouse message that moves nothing in") {
		t.Fatalf("%d wakes, %s", d.wakes, l)
	}
}

// A display that stays off, and a Windows that takes no request, end nothing and take a bounded time.
func TestADisplayThatStaysOff(t *testing.T) {
	d, l := &fake{is: Off, refuse: true}, &lines{}
	from := time.Now()
	hold(d, l.logf, l.logf, nil, short)()
	hold(d, l.logf, l.logf, func() error { return errors.New("no") }, short)()
	if took := time.Since(from); took > 2*time.Second || strings.Count(l.String(), "did not wake") != 2 {
		t.Fatalf("%s, %s", took, l)
	}
}

func TestADisplayThatIsOnIsNotWaitedFor(t *testing.T) {
	for _, s := range []State{On, Dimmed} {
		d, l := &fake{is: s}, &lines{}
		from := time.Now()
		hold(d, l.logf, l.logf, func() error { t.Error("nudged"); return nil }, times{time.Minute, time.Minute, time.Hour})()
		if time.Since(from) > 10*time.Second || d.wakes != 1 || l.String() != "" {
			t.Fatalf("state %d: %d wakes, %s", s, d.wakes, l)
		}
	}
}

// A worker's first session: Windows says "off" a moment after it was asked, and only the mouse message wakes
// this display. Unknown was once taken for on.
func TestTheFirstStateComesAMomentLater(t *testing.T) {
	d, l := &fake{is: Unknown}, &lines{}
	time.AfterFunc(2*time.Millisecond, func() { d.set(Off) })
	hold(d, l.logf, l.logf, func() error { d.set(On); return nil }, times{10 * time.Second, 50 * time.Millisecond, time.Hour})()
	if d.state() != On || !strings.Contains(l.String(), "it was off; woken by a mouse message") || strings.Count(l.String(), "\n") != 1 {
		t.Fatalf("%v, %s", d.state(), l)
	}
	d, l = &fake{is: Unknown}, &lines{}
	time.AfterFunc(2*time.Millisecond, func() { d.set(On) })
	hold(d, l.logf, l.logf, func() error { t.Error("nudged a display that is on"); return nil }, times{10 * time.Second, 50 * time.Millisecond, time.Hour})()
	if l.String() != "" {
		t.Fatal(l)
	}
}

// A Windows that never says the state gets both ways, one line, and is not waited for long.
func TestAStateThatNeverComes(t *testing.T) {
	d, l, nudged := &fake{is: Unknown}, &lines{}, 0
	from := time.Now()
	hold(d, l.logf, l.logf, func() error { nudged++; return nil }, times{20 * time.Millisecond, time.Minute, time.Hour})()
	if time.Since(from) > 10*time.Second || d.wakes != 1 || nudged != 1 {
		t.Fatalf("%s, %d wakes, nudged %d", time.Since(from), d.wakes, nudged)
	}
	if s := l.String(); !strings.Contains(s, "Windows still does not say it") || strings.Count(s, "\n") != 1 {
		t.Fatal(s)
	}
}

// The look during the session has the second way too: once for as long as the display stays off.
func TestTheMouseMessageDuringTheSession(t *testing.T) {
	quick := times{first: time.Millisecond, wait: 5 * time.Millisecond, every: 2 * time.Millisecond}
	eventually := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	d, l := &fake{is: On}, &lines{}
	var nudged atomic.Int32
	letGo := hold(d, l.logf, l.logf, func() error { nudged.Add(1); d.set(On); return nil }, quick)
	d.set(Off)
	eventually("not woken by the mouse message, or not said", func() bool {
		return d.state() == On && strings.Contains(l.String(), "went off during the session; woken by a mouse message")
	})
	letGo()

	d, l = &fake{is: Off}, &lines{} // off from the start, and nothing helps
	nudged.Store(0)
	letGo = hold(d, l.logf, l.logf, func() error { nudged.Add(1); return nil }, quick)
	n := d.woken()
	eventually("not tried again", func() bool { return d.woken() > n+5 })
	if nudged.Load() != 1 || strings.Contains(l.String(), "went off") {
		t.Fatalf("nudged %d times, %s", nudged.Load(), l)
	}
	d.set(On)
	eventually("not said that it is on", func() bool { return strings.Contains(l.String(), "it is on now") })
	letGo()

	d, l = &fake{is: Off}, &lines{} // the message could not be sent at the start: it is tried again
	nudged.Store(0)
	letGo = hold(d, l.logf, l.logf, func() error {
		if nudged.Add(1) < 3 {
			return errors.New("another desktop")
		}
		d.set(On)
		return nil
	}, quick)
	eventually("not sent later", func() bool { return strings.Contains(l.String(), "it was still off; woken by a mouse message") })
	letGo()
}

// Off during the session: woken again, said once however long it stays off, and never after the end.
func TestItIsWokenAgainDuringTheSession(t *testing.T) {
	d, l := &fake{is: On}, &lines{}
	letGo := hold(d, l.logf, l.logf, nil, times{short.first, short.wait, 2 * time.Millisecond})
	d.set(Off)
	for end := time.Now().Add(5 * time.Second); d.woken() < 5; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d wakes", d.woken())
		}
	}
	letGo()
	n := d.woken()
	time.Sleep(20 * time.Millisecond)
	if d.woken() != n || strings.Count(l.String(), "went off") != 1 {
		t.Fatalf("%d wakes after %d, %s", d.woken(), n, l)
	}
}
