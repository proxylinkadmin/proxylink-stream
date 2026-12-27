// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pcready decides what this PC says about its own streamer in the status word of every
// keep-alive (package pcstatus; the server's health check reads it): whether the worker
// is READY, the restart policy's count of quick ends in a row, and the PC's healthy mark.
//
// READY is true only while ALL of these hold, each asked again and again by Run, none of them
// reading a pixel of the screen (nobody is watching: the first capture of a PC's screen happens
// only after a grant verified, as before):
//
//  1. Service: the SERVICE answered this worker's health question on its pipe (svcpipe 'H') in
//     this pass: it is up, and it said the restart policy's quick-end count and its healthy mark (1..3600 s),
//     and the count is 0 (after a quick end: once this worker has lived the healthy mark).
//  2. Console: the worker is in the active console session and the desktop that receives input
//     can be opened (capture.ConsoleReady on Windows: two session ids compared and one
//     OpenInputDesktop; what Desktop Duplication needs before it can be made, without making it).
//  3. Encoder: the session's OWN encoder path (hardware H.264 in its child process, its software
//     fallback, or VP8) opened and encoded one SYNTHETIC picture, which was thrown away
//     (EncoderProbe). Asked once per worker, not per pass: the answer stands until a session ends
//     with an encoder error (SessionFailed), and then it is asked again no sooner than RetryMin,
//     doubling to RetryMax with every further such session whatever the check answered between
//     (never a loop of child processes: the lesson of an earlier restart loop; and the check is not what a session meets).
//     A session that sent frames and ended without such an error proves it (SessionProved).
//
// The intended meaning of `ready` is "one frame captured and encoded, then discarded". This
// package does NOT capture: the encoder half is done on a synthetic picture, the capture half is
// reduced to its preconditions (2). So READY here does not prove that Desktop Duplication itself
// works on this PC; a session whose capture fails takes `ready` back at once (CaptureFailed) and
// holds it off for its OWN wait (1 min, doubling to 15 with every further such session), which no
// encoder check shortens or resets: only a session that sent frames, or a new worker, does. A
// capture that HANGS cannot say so: the session watchdog ends the worker (exit 3), the service
// counts such workers in a row and, from the second on, the next worker starts with the same hold
// (hungBefore).
//
// Anything else is NOT ready: a check that failed, a check not yet asked, a word older than Stale
// (the pass is stuck: a hung encoder probe, a service that does not answer), no tracker at all.
// When the service's answer is not known the quick-end count is said as UnknownQuick (255, "that
// many or more"), never as 0. Unknown is never healthy.
//
// QUICK ENDS are the restart policy's, the service's own count (winsvc.RestartPolicy: a worker that ended within
// its healthy mark of its start, in a row), kept in the SERVICE's memory and asked over the pipe;
// the worker holds no count of its own and nothing is written to disk. Why memory: the count
// belongs to one service process; after 6 it stops itself, a person starts it again and the count
// begins at 0 by design (the stopped state is read by the server's check job, not by this word).
package pcready

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
)

const (
	// HealthySeconds: ONE constant with the restart policy's healthy mark (winsvc.NewRestartPolicy, a test holds
	// them equal) and the server's own healthy time. Said in
	// the word only when the service's own answer is not known.
	HealthySeconds = 60
	// UnknownQuick: the quick-end count of a word whose service answer is not known.
	UnknownQuick = 255

	DefaultEvery    = 5 * time.Second
	DefaultStale    = 30 * time.Second
	DefaultRetryMin = time.Minute
	DefaultRetryMax = 15 * time.Minute
)

// Checks: the three questions. Each returns an error for "no" AND for "not known".
type Checks struct {
	// Service: the restart policy's quick ends in a row, the service's healthy mark in seconds, and how many
	// workers in a row before this one ended because a session HUNG (the watchdog's exit),
	// none proved since.
	Service func() (quick uint8, healthy uint16, hung uint8, err error)
	Console func() error
	Encoder func() error
}

// unknown: what is said when nothing better is known.
func unknown() pcstatus.Word {
	return pcstatus.Word{Ready: false, QuickEnds: UnknownQuick, Healthy: HealthySeconds}
}

type encState int

const (
	encNotAsked encState = iota
	encOK
	encFailed
)

type Tracker struct {
	c Checks
	// Every: the time between passes. Stale: a word older than this is not said (unknown instead).
	Every, Stale time.Duration
	// RetryMin, RetryMax: the wait before the encoder is asked again after a failure.
	RetryMin, RetryMax time.Duration
	// Busy: a session runs now. The encoder is never probed beside a running session.
	Busy func() bool
	Now  func() time.Time
	Logf func(string, ...any)

	mu      sync.Mutex
	word    pcstatus.Word
	at      time.Time
	have    bool
	why     string
	enc     encState
	encWhy  string
	encNext time.Time
	encBack time.Duration
	// encSess: a SESSION ended with an encoder error and none has proved
	// the encoder since. The check encodes a synthetic 720p picture; a session opens the encoder
	// at the screen's own size and feeds it the real picture, so a passing check does not test
	// what failed: it makes the PC ready on trial and leaves encBack standing.
	encSess bool
	// A session's CAPTURE failed (CaptureFailed). Kept apart from the encoder: the encoder check
	// encodes a synthetic picture and says nothing about the screen, so it never clears this.
	// capBack is 0 only on a worker that never had a capture failure or whose session proved
	// capture since (SessionProved); capNext is when `ready` may be said again on trial.
	capWhy  string
	capNext time.Time
	capBack time.Duration
	// lostUntil: a session that had SENT frames lost its source. Ready is
	// held off until then; capBack is neither doubled nor cleared by it (CaptureLost).
	lostUntil time.Time
	// hungSeen: the service's count of hung workers was read (once per tracker: the first answer).
	hungSeen bool
	// Proved: called (on its own goroutine) when a session proved capture and encoder, so the
	// service forgets its count of hung workers. nil = nobody to tell.
	Proved  func()
	changed chan struct{}
	kick    chan struct{}
}

func New(c Checks) *Tracker {
	return &Tracker{c: c, Every: DefaultEvery, Stale: DefaultStale, RetryMin: DefaultRetryMin, RetryMax: DefaultRetryMax,
		changed: make(chan struct{}, 1), kick: make(chan struct{}, 1)}
}

func (t *Tracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Tracker) logf(f string, a ...any) {
	if t.Logf != nil {
		t.Logf(f, a...)
	}
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Word: what the next keep-alive says. Never ready from a word older than Stale.
func (t *Tracker) Word() pcstatus.Word {
	if t == nil {
		return unknown()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.have || t.now().Sub(t.at) > t.Stale || t.now().Before(t.at) {
		return unknown()
	}
	return t.word
}

// Why: the reason the last pass was not ready ("" when it was), for the log and `status`.
func (t *Tracker) Why() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.why
}

// Changes: poked when the word a keep-alive would carry changed (send one now).
func (t *Tracker) Changes() <-chan struct{} { return t.changed }

// CaptureFailed: a session ended because the screen SOURCE could not be opened or stopped giving
// pictures. Ready is taken back at once and is not said again for the
// capture wait: RetryMin after the first such session, doubling with every further one up to
// RetryMax. Nothing on this PC can test capture without reading the screen, so the wait is ended
// by nothing but time, and the doubling by nothing but a session that sent frames
// (SessionProved) or a new worker: a passing encoder check resets neither. The encoder's own
// state is left as it is (it was not what failed).
func (t *Tracker) CaptureFailed(why string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.capBack == 0 {
		t.capBack = t.RetryMin
	} else if t.capBack *= 2; t.capBack > t.RetryMax {
		t.capBack = t.RetryMax
	}
	t.capWhy, t.capNext = "a session ended with: "+why, t.now().Add(t.capBack)
	was := t.word.Ready
	t.word.Ready = false
	t.why = "capture: " + t.capWhy
	back := t.capBack
	t.mu.Unlock()
	t.logf("ready: no (capture: %s); not said again for %s, whatever the encoder check says", why, back)
	if was {
		poke(t.changed)
	}
}

// CaptureLost: a session that had SENT frames ended because its source
// then failed. Capture worked when the session opened, so this is not the broken PC CaptureFailed
// is for: if Desktop Duplication returns an error on a lock, a UAC prompt, a mode change or a
// switch of user that the source does not absorb, a healthy PC that people lock in a session
// would otherwise walk to 15 min of "not ready". So: ready is taken back at once and held off
// for RetryMin (or the wait a capture failure already stands at, when that is longer), and the
// doubling is left exactly as it is: not doubled, and not cleared either (the session did not
// end clean; only SessionProved clears).
//
// The cost, knowingly: a PC whose capture gives some frames and then fails EVERY time is
// offered again after RetryMin each time, never longer. The person did get a picture first, and
// the server's own evidence (pc_stalled, pc_lost) sees it. Whether real Windows ends a session
// this way at a lock or a UAC prompt is not known: the log line says frames and duration so the
// a test run (check 3) can tell which event it was.
func (t *Tracker) CaptureLost(why string, frames int, after time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	hold := max(t.RetryMin, t.capBack)
	if until := t.now().Add(hold); until.After(t.lostUntil) {
		t.lostUntil = until
	}
	t.capWhy = "a session lost its source after it had sent frames: " + why
	was := t.word.Ready
	t.word.Ready = false
	t.why = "capture: " + t.capWhy
	back := t.capBack
	t.mu.Unlock()
	t.logf("ready: no (capture LOST after %d frames in %s: %s); not said again for %s. Not doubled (the wait after a capture failure stays %s): frames were sent, so capture worked when the session opened. If this follows a lock, a UAC prompt, a resolution change or a switch of user, that event ends sessions on this PC",
		frames, after.Round(time.Second), why, hold, back)
	if was {
		poke(t.changed)
	}
}

// capHeldLocked: a capture failure, a hung worker before this one or a lost source still holds
// `ready` off.
func (t *Tracker) capHeldLocked() bool {
	now := t.now()
	return (t.capBack > 0 && now.Before(t.capNext)) || now.Before(t.lostUntil)
}

// SessionFailed: a session ended with an ENCODER error. Ready is taken back at once, and the
// encoder is asked again no sooner than the retry wait: RetryMin after the first such session,
// doubling with every further one up to RetryMax. A check that passes after it says ready on
// trial and resets NOTHING of the doubling (the check encodes a synthetic
// 720p picture, the session failed on the real one; before, a PC whose encoder fails only in a
// session was ready again after 1 min every time). Only a session that sent frames and ended
// clean (SessionProved), or a new worker, ends the doubling.
func (t *Tracker) SessionFailed(why string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.encSess = true
	t.encFailedLocked("a session ended with: " + why)
	was := t.word.Ready
	t.word.Ready = false
	t.why = "encoder: " + t.encWhy
	t.mu.Unlock()
	if was {
		t.logf("ready: no (%s)", why)
		poke(t.changed)
	}
}

// SessionProved: a session sent frames and ended with no capture or encoder error.
func (t *Tracker) SessionProved() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.enc, t.encWhy, t.encBack, t.encNext, t.encSess = encOK, "", 0, time.Time{}, false
	t.capWhy, t.capBack, t.capNext, t.lostUntil = "", 0, time.Time{}, time.Time{} // it sent frames: capture works
	proved := t.Proved
	t.mu.Unlock()
	if proved != nil {
		go proved() // the service's pipe may take seconds; a session's end never waits for it
	}
	poke(t.kick)
}

// hungBefore: the service's FIRST answer to this tracker said that n workers in a row before
// this one ended because a session hung. A hang is a capture (or
// encoder) call that never returned: the worker could not say CaptureFailed, it could only exit,
// and without this a new worker would say ready within seconds with no memory, for ever.
//
// The FIRST hang holds nothing: it may be a hiccup (a PC that was starved for a moment), the
// new process already is the cure, and a hold only keeps the technician out for a minute more. From
// the second in a row it is a PC that hangs: ready is held off for RetryMin doubled n-2 times (0, 1,
// 2, 4, 8, 15 min), then said on trial; a session that then hangs makes the service's count n+1 and
// the next worker's wait the double. Only a session that sent frames and ended clean ends it
// (SessionProved, which also tells the service).
func (t *Tracker) hungBefore(n uint8) {
	t.mu.Lock()
	if t.hungSeen {
		t.mu.Unlock()
		return
	}
	t.hungSeen = true
	if n == 0 {
		t.mu.Unlock()
		return
	}
	if n == 1 {
		t.mu.Unlock()
		t.logf("ready: a session of the worker before this one hung, the first in a row: nothing is held off for it (a second one holds ready off for %s)", t.RetryMin)
		return
	}
	back := t.RetryMin
	for i := uint8(2); i < n && back < t.RetryMax; i++ {
		back *= 2
	}
	if back > t.RetryMax {
		back = t.RetryMax
	}
	if back > t.capBack {
		t.capBack = back
		t.capWhy = fmt.Sprintf("a session of the worker before this one hung (%d in a row): a capture or encoder call never returned", n)
		t.capNext = t.now().Add(back)
	}
	why, back := t.capWhy, t.capBack
	t.mu.Unlock()
	t.logf("ready: no (capture: %s); not said for %s, whatever the encoder check says", why, back)
}

func (t *Tracker) encFailedLocked(why string) {
	if t.encBack == 0 {
		t.encBack = t.RetryMin
	} else if t.encBack *= 2; t.encBack > t.RetryMax {
		t.encBack = t.RetryMax
	}
	t.enc, t.encWhy, t.encNext = encFailed, why, t.now().Add(t.encBack)
}

var errNoCheck = errors.New("no such check in this build")

// encStarted: Why() while the encoder check runs (and for ever, if it never returns).
const encStarted = "encoder: the check started and has not answered"

// Refresh: one pass over the checks. It blocks for as long as they do; Run calls it.
func (t *Tracker) Refresh() {
	w := unknown()
	why := ""
	note := func(s string) {
		if why == "" {
			why = s
		}
	}
	svcOK := false
	if t.c.Service == nil {
		note("service: " + errNoCheck.Error())
	} else if q, h, hung, err := t.c.Service(); err != nil {
		note("service: " + err.Error())
	} else if h < 1 || h > pcstatus.MaxHealthy {
		note("service: a healthy mark outside 1..3600 s")
	} else {
		t.hungBefore(hung) // acts on the first answer only
		w.QuickEnds, w.Healthy, svcOK = q, h, true
		// Ready only while the service counts NO quick end. The count is said
		// as it is; the server offers nothing above 0 anyway, and a `ready` said beside a count
		// that then drops to 0 would have to be taken back for the new numbers (the pacer's
		// rule), which the server reads as "a worker restarted under this connection". The
		// encoder is still asked meanwhile (svcOK): a check that kills the worker must be one of
		// the restart policy's quick ends, not hide behind the healthy mark.
		if q != 0 {
			note(fmt.Sprintf("service: %d quick ends in a row; ready once this worker has lived the healthy mark", q))
		}
	}
	conOK := false
	if t.c.Console == nil {
		note("console: " + errNoCheck.Error())
	} else if err := t.c.Console(); err != nil {
		note("console: " + err.Error())
	} else {
		conOK = true
	}

	t.mu.Lock()
	enc, encWhy, due := t.enc, t.encWhy, !t.now().Before(t.encNext)
	capHeld, capWhy := t.capHeldLocked(), t.capWhy
	t.mu.Unlock()
	if capHeld {
		note("capture: " + capWhy)
	}
	// The encoder is asked only when the cheap checks passed (nothing is started on a PC that
	// could not be offered anyway: also not while a capture failure holds `ready` off), never
	// beside a running session, and after a failure only once its wait is over.
	if svcOK && conOK && !capHeld && enc != encOK && due && (t.Busy == nil || !t.Busy()) {
		var err error
		if t.c.Encoder == nil {
			err = errNoCheck
		} else {
			// A check that never returns leaves this pass stuck for the
			// worker's life (the word goes stale: unknown). Say where it stands BEFORE the call.
			t.mu.Lock()
			t.why = encStarted
			t.mu.Unlock()
			t.logf("ready: the encoder check started (one synthetic picture; if no line follows, it hangs)")
			err = t.c.Encoder()
		}
		t.mu.Lock()
		switch {
		case t.enc == encOK: // a session proved it meanwhile
		case err != nil:
			t.encFailedLocked(err.Error())
			t.logf("ready: the encoder check failed: %v (asked again in %s)", err, t.encBack)
		case t.encSess:
			// A session's encoder error stands behind this pass. Ready on trial; the
			// wait a next session failure doubles from is kept.
			t.enc, t.encWhy, t.encNext = encOK, "", time.Time{}
		default: // the check failed before any session: it tests exactly what failed
			t.enc, t.encWhy, t.encBack, t.encNext = encOK, "", 0, time.Time{}
		}
		enc, encWhy = t.enc, t.encWhy
		t.mu.Unlock()
	} else {
		t.mu.Lock()
		enc, encWhy = t.enc, t.encWhy // SessionFailed may have come while the checks ran
		t.mu.Unlock()
	}
	switch enc {
	case encNotAsked:
		note("encoder: not asked yet")
	case encFailed:
		note("encoder: " + encWhy)
	}
	w.Ready = svcOK && conOK && !capHeld && enc == encOK && why == ""

	t.mu.Lock()
	if t.enc != encOK { // taken back between the read above and here: never ready over it
		w.Ready = false
		if why == "" {
			why = "encoder: " + t.encWhy
		}
	}
	if t.capHeldLocked() { // a capture failure came while the checks ran
		w.Ready = false
		if why == "" {
			why = "capture: " + t.capWhy
		}
	}
	trial := w.Ready && t.capBack > 0 && !t.word.Ready
	encTrial := w.Ready && t.encSess && t.encBack > 0 && !t.word.Ready
	capBack, encBack := t.capBack, t.encBack
	changed := !t.have || t.word != w
	said := t.why != why || !t.have
	t.word, t.at, t.have, t.why = w, t.now(), true, why
	t.mu.Unlock()
	if said {
		if w.Ready && trial {
			t.logf("ready: yes, on trial: the last session's capture failed or hung and none has proved it since (a next failure holds ready off for %s)", min(2*capBack, t.RetryMax))
		} else if w.Ready && encTrial {
			t.logf("ready: yes, on trial: the last session's encoder failed, the check on a synthetic picture passed, and no session has proved it since (a next failure holds ready off for %s)", min(2*encBack, t.RetryMax))
		} else if w.Ready {
			t.logf("ready: yes (quick ends %d, healthy mark %d s)", w.QuickEnds, w.Healthy)
		} else {
			t.logf("ready: no (%s)", why)
		}
	}
	if changed {
		poke(t.changed)
	}
}

// Run: a pass now, then one every Every (and at once after SessionProved) until ctx ends.
func (t *Tracker) Run(ctx context.Context) {
	for {
		t.Refresh()
		select {
		case <-ctx.Done():
			return
		case <-time.After(t.Every):
		case <-t.kick:
		}
	}
}
