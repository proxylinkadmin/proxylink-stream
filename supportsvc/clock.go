// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"errors"
	"time"
)

// MaxBudget is the longest a support session may be.
const MaxBudget = 480 * time.Minute

// Expiry is the session's time on a clock that counts SLEEP. It is fed two readings: the wall clock,
// and Windows' interrupt time, which counts sleep and never goes backwards. What has passed is the
// LARGER of the two differences: a PC that slept across the end has no time left when it wakes, and a
// wall clock set back gains nothing. A wall clock set forward ends the session early: the safe side.
type Expiry struct {
	budget    time.Duration
	startWall time.Time
	startMono time.Duration
}

func NewExpiry(budget time.Duration, wall time.Time, mono time.Duration) (Expiry, error) {
	if budget <= 0 || budget > MaxBudget {
		return Expiry{}, errors.New("a time outside 0 to 480 minutes")
	}
	return Expiry{budget: budget, startWall: wall.Round(0), startMono: mono}, nil
}

// Left: zero or less means the time is up. Round(0) takes Go's own monotonic reading off: with it,
// Sub would not see that the wall clock was set.
func (e Expiry) Left(wall time.Time, mono time.Duration) time.Duration {
	return e.budget - max(mono-e.startMono, wall.Round(0).Sub(e.startWall), 0)
}

// The redial: a plain 2 to 3 s, each dial given up after streamer.SupportDialTimeout. Our server drops
// the packets of a PC it was not told about yet, so the first dials are expected to hear nothing.
const (
	RedialMin = 2 * time.Second
	RedialMax = 3 * time.Second
)

// Redial: the wait before the next dial. rnd is rand.Int63n.
func Redial(rnd func(int64) int64) time.Duration {
	return RedialMin + time.Duration(rnd(int64(RedialMax-RedialMin)+1))
}

// How long our server may be out of reach.
const (
	NoIngestBeforeReady = time.Minute
	NoIngestAfterReady  = 5 * time.Minute // a Wi-Fi drop or our own restart does not end a session
)

// maxStep: one look counts for no more than this, so the time a PC was asleep, when nothing could be
// dialled, is not time our server was out of reach.
const maxStep = 2 * time.Second

// Counter adds up the time something lasted, in the steps of the service's loop.
type Counter struct{ d time.Duration }

func (c *Counter) Add(step time.Duration) time.Duration {
	c.d += min(max(step, 0), maxStep)
	return c.d
}
func (c *Counter) Reset() { c.d = 0 }

// Reach: is our server out of reach for too long?
type Reach struct{ out Counter }

// Step: step has passed; up: the connection is up now; ready: the first ready was said.
func (r *Reach) Step(step time.Duration, up, ready bool) (tooLong bool) {
	if up {
		r.out.Reset()
		return false
	}
	limit := NoIngestBeforeReady
	if ready {
		limit = NoIngestAfterReady
	}
	return r.out.Add(step) >= limit
}
