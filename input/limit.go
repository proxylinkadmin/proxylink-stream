// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import "time"

// Caps per kind, enforced twice with the SAME numbers: by ingest (a
// flood never reaches wg0) and by the PC (a compromised relay still cannot
// drive the PC faster than a person). Text is counted in UTF-16 units.
type rate struct {
	perSec float64
	burst  float64
}

var caps = map[byte]rate{
	KindKey:       {60, 40},
	KindText:      {200, 2000}, // 2,000 units per 10 s
	KindMove:      {120, 40},
	KindButton:    {30, 10},
	KindWheel:     {60, 20},
	KindRelease:   {5, 5},
	KindSAS:       {0.2, 1}, // one per 5 s
	KindLock:      {0.2, 1},
	KindClipPut:   {0.5, 2},
	KindClipFiles: {0.5, 2},
	KindClipGet:   {1, 4},       // the page asks again for ~2 s after a Ctrl+C until the PC proves it copied
	KindOutput:    {1.0 / 3, 3}, // another screen: three at once, then one per 3 s (each is a new encoder and a whole key frame)
}

type bucket struct {
	tokens float64
	at     time.Time
}

// Limiter: one token bucket per kind. Not safe for concurrent use.
type Limiter struct{ b map[byte]*bucket }

func NewLimiter() *Limiter { return &Limiter{b: map[byte]*bucket{}} }

// Allow: may this event pass now. Text and clipboard cost their length.
func (l *Limiter) Allow(e Event, now time.Time) bool {
	r, ok := caps[e.Kind]
	if !ok {
		return false
	}
	cost := 1.0
	if e.Kind == KindText {
		cost = float64(len(e.Units))
	}
	b := l.b[e.Kind]
	if b == nil {
		b = &bucket{tokens: r.burst, at: now}
		l.b[e.Kind] = b
	}
	if d := now.Sub(b.at); d > 0 { // an earlier time than the last one gives nothing and takes nothing
		b.tokens = min(r.burst, b.tokens+d.Seconds()*r.perSec)
		b.at = now
	}
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}
