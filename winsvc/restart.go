// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"fmt"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// RestartPolicy decides when the service starts the worker again.
//
// Earlier versions started a worker that died at once again every 2 s for ever:
// a new SYSTEM process in the user's session every 2 s, and a log line each
// time. Now:
//
//   - a worker that lived at least Healthy (60 s) was fine: the next one
//     starts at once and the count of quick deaths is forgotten;
//   - a worker that died sooner waits Min (2 s), then 4, 8 ... up to Max
//     (1 min) before the next one;
//   - after GiveUp (6) quick deaths in a row the service starts no more
//     workers and stops itself, with one line in service.log saying why.
//     A person reads worker.log, fixes the cause and starts the service.
//
// A worker the service ended itself (the console session changed) is not a
// death and counts nothing.
//
// A failed START (Windows refused to make the process or to put it in its job)
// leaves no process behind and is counted apart, with a doubling wait of its own.
// It NEVER ends the service: nothing would start it again, and the cause may pass
// by itself (short memory, a security product, a session still being made). From
// the StartSlow-th (10, about 5 minutes) in a row it is one try every SlowWait
// (5 minutes), without end. A start that worked forgets all of it. Another
// console session (there it may well work) forgets the count and cuts what is
// left of the wait to Max; not to nothing, or a console that flaps would make a
// process every few seconds.
//
// Pure: no clock of its own, so a test drives it with any time.
type RestartPolicy struct {
	Min, Max time.Duration
	Healthy  time.Duration
	GiveUp   int
	// StartSlow: from this many failed starts in a row, one try every SlowWait
	StartSlow int
	SlowWait  time.Duration

	back      time.Duration // the next wait after a quick end
	startBack time.Duration // ... and after a failed start
	quick     int
	failed    int
	next      time.Time
	dead      bool
}

func NewRestartPolicy() *RestartPolicy {
	return &RestartPolicy{Min: 2 * time.Second, Max: time.Minute, Healthy: time.Minute, GiveUp: 6, StartSlow: 10, SlowWait: 5 * time.Minute}
}

func (p *RestartPolicy) init() {
	if p.back == 0 {
		p.back = p.Min
	}
	if p.startBack == 0 {
		p.startBack = p.Min
	}
}

// MayStart: may a worker be started now?
func (p *RestartPolicy) MayStart(now time.Time) bool { return !p.dead && !now.Before(p.next) }

// GaveUp: no worker will be started again by this service process.
func (p *RestartPolicy) GaveUp() bool { return p.dead }

// Started: a start worked.
func (p *RestartPolicy) Started() { p.failed, p.startBack = 0, p.Min }

// SessionChanged: the console went to another session.
func (p *RestartPolicy) SessionChanged(now time.Time) {
	p.failed = 0
	if soon := now.Add(p.Max); p.next.After(soon) {
		p.next = soon
	}
}

// StartFailed: the start itself failed. Returns the wait before the next try: doubling, then SlowWait.
func (p *RestartPolicy) StartFailed(now time.Time) time.Duration {
	p.init()
	w := p.startBack
	if p.failed++; p.failed >= p.StartSlow {
		w = p.SlowWait
	}
	p.next = now.Add(w)
	if p.startBack *= 2; p.startBack > p.Max {
		p.startBack = p.Max
	}
	return w
}

// StartsSlow: so many starts failed in a row that they are SlowWait apart now.
func (p *RestartPolicy) StartsSlow() bool { return p.failed >= p.StartSlow }

// Ended: the worker ended by itself after it lived for `lived`. Returns how
// long the service waits before the next start, and a line for the log.
func (p *RestartPolicy) Ended(now time.Time, lived time.Duration) (time.Duration, string) {
	p.init()
	if lived >= p.Healthy {
		p.quick, p.back, p.next = 0, p.Min, now
		return 0, fmt.Sprintf("service: the worker ended after %s; starting a new one", lived.Round(time.Second))
	}
	p.quick++
	if p.quick >= p.GiveUp {
		p.dead = true
		return 0, fmt.Sprintf("service: the worker ended within %s of its start %d times in a row (last after %s); "+
			"giving up and stopping the service. Read worker.log, fix the cause, then start the service again (sc start %s)",
			p.Healthy, p.quick, lived.Round(time.Millisecond), Name)
	}
	w := p.back
	p.next = now.Add(w)
	if p.back *= 2; p.back > p.Max {
		p.back = p.Max
	}
	return w, fmt.Sprintf("service: the worker ended after %s (%d of %d quick ends in a row); next start in %s",
		lived.Round(time.Millisecond), p.quick, p.GiveUp, w)
}

// EndedHung: the worker ended ITSELF with svcpipe.ExitHung, because a
// session's capture or encoder call never returned. It is not one of the restart policy's quick ends: six hung
// sessions must not stop the service for good, and the count of them is the HealthBoard's, where
// the next worker reads it. A worker that lived the healthy mark is "fine" as in Ended. One that
// hung sooner waits the same doubling backoff as a quick end, so there is never a tight loop of
// processes, but the count of quick ends is left as it is and the service never gives up for it.
func (p *RestartPolicy) EndedHung(now time.Time, lived time.Duration) (time.Duration, string) {
	p.init()
	if lived >= p.Healthy {
		p.quick, p.back, p.next = 0, p.Min, now
		return 0, fmt.Sprintf("service: the worker ended itself after %s: a session's capture or encoder call hung; starting a new one", lived.Round(time.Second))
	}
	w := p.back
	p.next = now.Add(w)
	if p.back *= 2; p.back > p.Max {
		p.back = p.Max
	}
	return w, fmt.Sprintf("service: the worker ended itself after %s: a session's capture or encoder call hung (not counted as a quick end); next start in %s",
		lived.Round(time.Millisecond), w)
}

// WorkerEnded: what the service's loop does when the worker ended by itself with this exit code.
// One place for the policy and the board, so a test drives them exactly as Execute does.
func WorkerEnded(p *RestartPolicy, b *HealthBoard, now time.Time, lived time.Duration, code uint32) string {
	if code != svcpipe.ExitHung {
		_, line := p.Ended(now, lived)
		if code == svcpipe.ExitStuck {
			n, ends := b.Stuck(), "ends"
			if n == 1 {
				ends = "end"
			}
			return fmt.Sprintf("%s (exit code %d: a session did not end in time and no capture or encoder call was hung; worker.log says what it waited for; not counted as a hang; %d such %s since the service started)", line, code, n, ends)
		}
		return fmt.Sprintf("%s (exit code %d)", line, code)
	}
	_, line := p.EndedHung(now, lived)
	n := b.Hung()
	if n == 1 {
		return fmt.Sprintf("%s (exit code %d; the first hung one in a row: the next worker holds nothing off)", line, code)
	}
	return fmt.Sprintf("%s (exit code %d; %d hung in a row: the next worker holds ready off, 1 min after the second, doubling to 15, until a session sends frames and ends clean)", line, code, n)
}

// Afresh: what the next worker is to do is not what the last ones did, so how they ended says nothing about it.
func (p *RestartPolicy) Afresh(now time.Time) {
	p.init()
	p.quick, p.back, p.next = 0, p.Min, now
}

// Quick: the quick ends in a row counted so far (device signals).
func (p *RestartPolicy) Quick() int { return p.quick }

// HealthBoard (device signals): what the service's PIPE may read
// of the restart policy while the service's loop owns the policy. The loop publishes, right before it starts a
// worker, the policy's count and that worker's start; the pipe answers the worker's health question
// (svcpipe 'H') from it, and the worker says the answer to ingest (packages pcready, pcstatus).
//
// The answer follows the restart policy's own rule, applied to the worker that is asking: once it has lived the
// healthy mark it "was fine" and the count of quick ends before it is forgotten (Ended does exactly
// that when it ends), so the board says 0 from that moment; before it, the count as published.
// In memory only, like the policy: it belongs to one service process.
type HealthBoard struct {
	mu      sync.Mutex
	set     bool
	quick   int
	started time.Time
	healthy time.Duration
	// hung: workers in a row that ended with svcpipe.ExitHung (a capture
	// or encoder call hung in a session), with no session proved since. Not the restart policy's: it is not reset
	// by a worker's age, only by Proved, and it never stops the service. Each new worker reads
	// it with its health answer and starts its capture hold from it (pcready).
	hung int
	// stuck: workers that ended with svcpipe.ExitStuck since the service started. For service.log only:
	// nothing is decided by it and no worker reads it.
	stuck int
}

// Stuck: one more worker ended because a session did not end in time. Returns the count so far.
func (b *HealthBoard) Stuck() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stuck++
	return b.stuck
}

// Hung: one more worker ended because a session hung. Returns the count in a row.
func (b *HealthBoard) Hung() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hung < 255 {
		b.hung++
	}
	return b.hung
}

// Proved: the worker said a session sent frames and ended clean.
func (b *HealthBoard) Proved() {
	b.mu.Lock()
	b.hung = 0
	b.mu.Unlock()
}

// HungInARow: what the next health answer says beside the restart policy's count.
func (b *HealthBoard) HungInARow() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hung
}

// Publish: a worker starts now, after `quick` quick ends in a row, under this healthy mark.
func (b *HealthBoard) Publish(quick int, started time.Time, healthy time.Duration) {
	b.mu.Lock()
	b.set, b.quick, b.started, b.healthy = true, quick, started, healthy
	b.mu.Unlock()
}

// Answer: the quick ends in a row and the healthy mark in whole seconds, as of now. Before any
// Publish, or with a clock that went back behind the start: -1 and 0, which the pipe answers as
// "cannot say" (the worker is then not ready).
func (b *HealthBoard) Answer(now time.Time) (quickEnds, healthySeconds int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.set || now.Before(b.started) {
		return -1, 0
	}
	hs := int(b.healthy / time.Second)
	if now.Sub(b.started) >= b.healthy {
		return 0, hs
	}
	return b.quick, hs
}
