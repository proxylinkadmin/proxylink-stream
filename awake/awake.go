// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package awake keeps the PC's display on while a technician is connected: it wakes a display that is off
// when the session starts, holds it on until the session ends, and then lets Windows count its idle time
// again and switch it off as before.
//
// Why: Desktop Duplication gives a black picture of a display that is off, and nothing after it. Seen on
// Windows 11 (tested).
//
// It reads no picture and sends no input. The caller may give a second way to wake the display (a mouse
// message that moves nothing, package inject), used only when Windows' own way did not work.
package awake

import (
	"fmt"
	"sync"
	"time"
)

// State is what Windows says of the console's display.
type State int32

const (
	Unknown State = -1
	Off     State = 0
	On      State = 1
	Dimmed  State = 2
)

// times: how long things may take; the tests have their own.
type times struct {
	// first: Windows says the display's state on a thread of its own, a moment after it was asked for the
	// first time in the process (2 ms on a test PC). Until then the state is Unknown, which is not "on".
	first time.Duration
	// wait: how long each way to wake the display gets. A test PC needed 100 ms. Twice this and the
	// capture's own first picture must fit in the time the server waits for the PC's hello.
	wait time.Duration
	// every: how often a session looks whether its display went off all the same.
	every time.Duration
}

var normal = times{first: 100 * time.Millisecond, wait: 700 * time.Millisecond, every: 5 * time.Second}

// display is Windows, or a test's stand-in.
type display interface {
	state() State
	wake() error                       // resets the display's idle time, which also switches it on
	keepOn() (letGo func(), err error) // Windows does not switch it off for being idle until letGo
}

// CurrentState: what Windows says of the display now; Unknown off Windows.
func CurrentState() State { return system().state() }

// Hold wakes the display and keeps it on until the function it returns is called, which may be called more
// than once and is never nil. logf takes what is said before Hold returns, later (from another goroutine)
// what is said after it. It takes no longer than twice times.wait. A display that cannot be woken is
// logged and is no error: the capture then shows what it can.
func Hold(logf, later func(string, ...any), nudge func() error) (letGo func()) {
	return hold(system(), logf, later, nudge, normal)
}

func hold(d display, logf, later func(string, ...any), nudge func() error, t times) func() {
	release, err := d.keepOn()
	if err != nil {
		logf("display: Windows does not take the request to keep it on: %v", err)
		release = func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	w := waker{d: d, nudge: nudge, times: t, stop: stop}
	var last outcome
	from := time.Now()
	switch w.firstState(from) {
	case On, Dimmed:
		if err := d.wake(); err != nil {
			logf("display: its idle time could not be reset: %v", err)
		}
	case Off:
		last = w.wakeUp(from)
		logf("display: it was off; %s", last.text)
	default:
		last = w.wakeUp(from)
		logf("display: Windows did not say at first whether it was on; %s", last.text)
	}
	go func() {
		defer close(done)
		w.watch(last, later)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
			release()
		})
	}
}

// waker wakes the display of one session.
type waker struct {
	d     display
	nudge func() error // may be nil
	times
	stop <-chan struct{} // the session ends: nothing is waited for or sent any more
}

// outcome of one try to wake the display.
type outcome struct {
	off    bool   // Windows says that it is still off
	nudged bool   // the mouse message was sent
	text   string // for the log: which way woke it, or that none did
}

// firstState waits for Windows' first word. Unknown: it did not come in time.
func (w *waker) firstState(from time.Time) State {
	for w.d.state() == Unknown && time.Since(from) < w.first {
		time.Sleep(time.Millisecond)
	}
	return w.d.state()
}

// wakeUp tries Windows' own way, and the mouse message when Windows does not say that the display is on
// after it.
func (w *waker) wakeUp(from time.Time) (o outcome) {
	how, failed := "by resetting its idle time", ""
	if err := w.d.wake(); err != nil {
		failed = fmt.Sprintf("; its idle time could not be reset: %v", err)
	}
	on := w.comesOn(from.Add(w.wait))
	if !on && w.nudge != nil && !w.stopped() {
		if err := w.nudge(); err != nil {
			failed += fmt.Sprintf("; the mouse message: %v", err)
		} else {
			o.nudged, how = true, "by a mouse message that moves nothing"
		}
		on = w.comesOn(from.Add(2 * w.wait))
	}
	ms := time.Since(from).Milliseconds()
	o.off = !on && w.d.state() == Off
	switch {
	case on:
		o.text = fmt.Sprintf("woken %s in %d ms", how, ms)
	case o.off:
		o.text = fmt.Sprintf("it did not wake in %d ms", ms)
	default:
		o.text = fmt.Sprintf("Windows still does not say it after %d ms", ms)
	}
	if !on && o.nudged {
		o.text += ", also not after a mouse message that moves nothing"
	}
	o.text += failed
	return o
}

// comesOn waits until Windows says that the display is on, at most until end, and not longer than
// times.first for a Windows that says nothing of it.
func (w *waker) comesOn(end time.Time) bool {
	for from := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		switch s := w.d.state(); {
		case s == On || s == Dimmed:
			return true
		case s == Unknown && time.Since(from) > w.first, time.Now().After(end), w.stopped():
			return false
		}
	}
}

func (w *waker) stopped() bool {
	select {
	case <-w.stop:
		return true
	default:
		return false
	}
}

// watch looks during the session whether the display went off, and wakes it again. A display that stays off
// (a closed lid) gets the mouse message once, not at every look, and one line in the log, not one every few
// seconds. last: how the start of the session ended.
func (w *waker) watch(last outcome, later func(string, ...any)) {
	t := time.NewTicker(w.every)
	defer t.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
		}
		if w.d.state() != Off {
			if last.off {
				go later("display: it is on now")
			}
			last = outcome{}
			continue
		}
		if last.off && (last.nudged || w.nudge == nil) {
			_ = w.d.wake()
			continue
		}
		was := last.off
		last = w.wakeUp(time.Now())
		switch {
		case w.stopped():
			return
		case !was:
			go later("display: it went off during the session; %s", last.text)
		case !last.off:
			go later("display: it was still off; %s", last.text)
		}
	}
}
