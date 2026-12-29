// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
)

// The session's watchdog (it judges the CALL, not the clock alone).
//
// It once knew one thing: "run has not returned 10 s after the session was told to end", and
// called every such case a hung capture or encoder call. But run also waits for the service's
// answers (8 s each), for the files part's end (up to 20 s) and for a PC that stands still for a
// while, and none of those may kill the worker or be counted as a hang. Now the capture thread and
// run each leave a mark of what they are in, and only ONE call into the capture or the encoder that
// did not return for HangAfter is a hang. A source or an encoder that is being opened makes many calls
// before there is an object to ask, so Config.SourceDoing and Config.EncoderDoing say the one it is in.
// A line being written to the log (doing.LogWrite) is no such call, wherever the thread is.

const (
	// DefaultEndAfter: Config.EndAfter's default. Above the longest honest end: the files part's 20 s
	// (filesEndWait) and three requests on the service's pipe one behind the other at 8 s each
	// (svcpipe.AnswerWait), 44 s. The input loop's end comes on top: some key-ups, and its last answers
	// for as long as one write may block (outbox.close, 5 s). Nothing on a PC that works, and an end that needs all 44 s is on a PC whose
	// service and files answer nothing at all.
	//
	// Meanwhile the PC does not dial, so an end over the page's reconnect budget (15 s, RECONNECT_MS)
	// loses that window. A shorter limit is not taken: it would cut a file copy's abort short, and it
	// ends the worker, while this one says `ready` with its first word once the end is over, unless
	// its capture or encoder failed.
	DefaultEndAfter = 45 * time.Second
	// logWait: how long the worker's end waits for its own log line. A disk or a log that blocks
	// must not keep a hung worker alive.
	logWait = time.Second
	// watchTick: how often the watchdog looks. stallGap: two looks this far apart mean the whole
	// process stood still. liveSlow: a call this long in a session that goes on gets a line.
	watchTick = 250 * time.Millisecond
	stallGap  = 2 * time.Second
	liveSlow  = 5 * time.Second
	// maxStallLines: "the PC stood still" lines per session.
	maxStallLines = 5
)

// callOp: a call into the source or the encoder (in: that object, which may know more), or a wait of run's.
type callOp struct {
	what  string
	since time.Time
	in    any
}

// enter, leave: the capture thread's mark, around every call into the source or the encoder.
func (x *sess) enter(what string, in any) { x.call.Store(&callOp{what, time.Now(), in}) }
func (x *sess) leave()                    { x.call.Store(nil) }

// waiting: run's mark, what it waits for from here on.
func (x *sess) waiting(what string) { x.wait.Store(&callOp{what: what, since: time.Now()}) }

// callNow: the call the capture thread is in, as the judge takes it (nil: in none).
type callNow struct {
	op    *callOp
	inner string    // the Windows call inside it, when the source or the encoder says
	at    time.Time // when the innermost one known began
}

func (x *sess) callNow() *callNow {
	op := x.call.Load()
	if op == nil {
		return nil
	}
	c := &callNow{op: op, at: op.since}
	// an inner word from before this call is left over from the last one
	if w, t := doing.Of(op.in); w != "" && !t.Before(op.since) {
		c.inner, c.at = w, t
	}
	return c
}

// inLog: the thread waits for the log, not for a driver.
func (c *callNow) inLog() bool { return c.inner == doing.LogWrite }

func (c *callNow) String() string {
	if c.inner == "" {
		return c.op.what
	}
	return c.op.what + " (" + c.inner + ")"
}

// judge decides, from looks at regular times. It has no clock of its own.
//
// Time is CHARGED, at most two ticks a look: while the PC (or this whole process) stands still no
// goroutine looks, and that time is not held against a call or an end that could not move either.
type judge struct {
	hangAfter, endAfter, tick time.Duration

	last           time.Time
	op             *callOp // the call being charged, and its innermost start
	at             time.Time
	inCall, ending time.Duration
	saidLive       bool
	saidSlow       bool
	stalls         int
	stalled        time.Duration
}

type verdict struct {
	stall time.Duration // the process stood still this long before this look
	live  bool          // once per call: over liveSlow in a session that goes on
	slow  bool          // once: the end takes over hangAfter and no call is hung
	hung  bool          // one call did not return: end the worker
	stuck bool          // endAfter is over and no single call is hung: end the worker, not as a hang
}

func (j *judge) look(now time.Time, ended bool, c *callNow) (v verdict) {
	dt := now.Sub(j.last)
	j.last = now
	if dt >= stallGap {
		v.stall = dt
		j.stalls++
		j.stalled += dt
	}
	dt = min(dt, 2*j.tick)
	switch {
	case c == nil || c.inLog():
		j.op, j.inCall, j.saidLive = nil, 0, false
	case c.op != j.op || !c.at.Equal(j.at):
		// another call, or the same one got on to its next Windows call: it moves
		j.op, j.at, j.inCall, j.saidLive = c.op, c.at, 0, false
	default:
		j.inCall += dt
	}
	if !ended {
		if j.inCall >= liveSlow && !j.saidLive {
			j.saidLive, v.live = true, true
		}
		return v
	}
	j.ending += dt
	switch {
	case j.ending >= j.hangAfter && j.inCall >= j.hangAfter:
		v.hung = true
	case j.ending >= j.endAfter:
		v.stuck = true
	case j.ending >= j.hangAfter && !j.saidSlow:
		j.saidSlow, v.slow = true, true
	}
	return v
}

// watchdog looks at the session until run has returned. Its own lines go out on goroutines of their
// own: a log that blocks must not stop the looking.
func (x *sess) watchdog() {
	cfg := x.a.cfg
	tick := max(min(watchTick, cfg.HangAfter/8), time.Millisecond)
	j := &judge{hangAfter: cfg.HangAfter, endAfter: cfg.EndAfter, tick: tick, last: time.Now()}
	t := time.NewTicker(tick)
	defer t.Stop()
	id := x.start.Session[:4]
	var told time.Time // when this watchdog first saw the session told to end
	for {
		select {
		case <-x.done:
			return
		case <-t.C:
		}
		select {
		case <-x.done: // both were ready
			return
		default:
		}
		now, ended := time.Now(), x.ctx.Err() != nil
		if ended && told.IsZero() {
			told = now
		}
		c := x.callNow()
		v := j.look(now, ended, c)
		if v.stall > 0 && j.stalls <= maxStallLines {
			go x.a.logf("session %x: the PC stood still for %s (nothing of this worker ran); it is not counted as a hang", id, secs(v.stall))
		}
		switch {
		case v.live:
			go x.a.logf("session %x: %s has not returned for %s; the session goes on and waits for it", id, c, secs(now.Sub(c.at)))
		case v.slow:
			go x.a.logf("session %x: slow end, not a hang: %s; the worker goes on (it ends itself after %s)", id, x.endState(now, told, c, j), cfg.EndAfter)
		case v.hung:
			x.a.C.Hung.Add(1)
			x.encoderHung(c)
			cfg.OnHung(fmt.Sprintf("session %x: a capture or encoder call is hung: %s has not returned for %s; %s", id, c, secs(now.Sub(c.at)), x.endState(now, told, nil, j)))
			close(x.gaveUp)
			return
		case v.stuck:
			x.a.C.Stuck.Add(1)
			cfg.OnStuck(fmt.Sprintf("session %x: did not end within %s, and no single capture or encoder call hung: %s", id, cfg.EndAfter, x.endState(now, told, c, j)))
			close(x.gaveUp)
			return
		}
	}
}

// encoderHung: the call that does not return is one into the encoder, and the worker ends now. What is written
// down of it gets logWait at most.
func (x *sess) encoderHung(c *callNow) {
	x.encMu.Lock()
	e := x.enc
	x.encMu.Unlock()
	if x.a.cfg.EncoderUsed == nil || e == nil || !strings.HasPrefix(c.op.what, "encoder") {
		return
	}
	u, said := EncoderUse{Codec: e.Codec(), Pictures: uint64(x.sent.Load()), Fault: "a call did not return: " + c.String()}, make(chan struct{})
	go func() { defer close(said); x.a.cfg.EncoderUsed(u) }()
	select {
	case <-said:
	case <-time.After(logWait):
	}
}

// endState: the state of a session that was told to end, for the watchdog's lines. Atomics and short
// locks only: nothing here may wait for a thread that is stuck or for the log (x.mu is held while
// the first write error is logged, so the frames are read from their own counter).
func (x *sess) endState(now, told time.Time, c *callNow, j *judge) string {
	var b strings.Builder
	fmt.Fprintf(&b, "told to end %s ago (%s)", secs(now.Sub(told)), trim(fmt.Sprint(context.Cause(x.ctx)), 120))
	if w := x.wait.Load(); w != nil {
		fmt.Fprintf(&b, ", waiting %s for %s", secs(now.Sub(w.since)), w.what)
	}
	if c != nil {
		fmt.Fprintf(&b, ", the capture thread is in %s for %s", c, secs(now.Sub(c.at)))
	}
	fmt.Fprintf(&b, "; %d frames sent", x.sent.Load())
	if ns := x.lastPic.Load(); ns != 0 {
		fmt.Fprintf(&b, ", last picture %s ago", secs(now.Sub(time.Unix(0, ns))))
		if p := x.pictureNow(); p.named {
			fmt.Fprintf(&b, " on desktop %q", p.desk)
		}
	}
	if j.stalls > 0 {
		fmt.Fprintf(&b, "; the PC stood still %d times (%s)", j.stalls, secs(j.stalled))
	}
	return b.String()
}

func secs(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }

// endWorker: the default OnHung and OnStuck. The line is written from its own goroutine and waited
// for logWait at most; then the process ends, whatever the log does.
func endWorker(logf func(string, ...any), line string, code int, exit func(int)) {
	if logf != nil {
		written := make(chan struct{})
		go func() {
			defer close(written)
			logf("%s; ending the worker (exit %d) so the service starts a fresh one", line, code)
		}()
		select {
		case <-written:
		case <-time.After(logWait):
		}
	}
	exit(code)
}
