// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"strings"
	"testing"
	"time"
)

// simulate drives the policy the way Execute does: a tick every 2 s, a worker
// started whenever the policy allows, which lives `life(n)` for start n.
func simulate(p *RestartPolicy, span time.Duration, life func(n int) time.Duration) (starts int, gaveUpAt time.Duration) {
	t0 := time.Unix(1_800_000_000, 0)
	var running bool
	var startedAt time.Time
	for el := time.Duration(0); el <= span; el += 2 * time.Second {
		now := t0.Add(el)
		if running && now.Sub(startedAt) >= life(starts) {
			running = false
			p.Ended(now, now.Sub(startedAt))
			if p.GaveUp() {
				return starts, el
			}
		}
		if !running && p.MayStart(now) {
			starts++
			running, startedAt = true, now
		}
	}
	return starts, -1
}

// A worker that exits at once is started at most ~7 times in
// 5 minutes. The rule before the fix (every end resets the wait to 2 s, i.e.
// Healthy = 0) counts 151 starts here: one every 2 s tick.
func TestAWorkerThatDiesAtOnceIsNotStartedEveryTwoSeconds(t *testing.T) {
	p := NewRestartPolicy()
	starts, gave := simulate(p, 5*time.Minute, func(int) time.Duration { return 0 })
	if starts > 7 {
		t.Fatalf("a worker that dies at once was started %d times in 5 minutes", starts)
	}
	if gave < 0 || !p.GaveUp() || p.MayStart(time.Unix(1_900_000_000, 0)) {
		t.Fatalf("the service did not give up (starts %d)", starts)
	}
	t.Logf("%d starts, gave up after %s", starts, gave)
}

func TestTheGiveUpLineSaysWhatToDo(t *testing.T) {
	p := NewRestartPolicy()
	var line string
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < p.GiveUp; i++ {
		_, line = p.Ended(now, time.Second)
		now = now.Add(time.Hour)
	}
	if !p.GaveUp() || !strings.Contains(line, "giving up") || !strings.Contains(line, "worker.log") {
		t.Fatalf("gave up %v, line %q", p.GaveUp(), line)
	}
}

// A worker that lives a minute or more resets everything: a PC whose worker
// dies once a day (a driver hang) is never given up on.
func TestAHealthyWorkerResetsTheCount(t *testing.T) {
	p := NewRestartPolicy()
	starts, gave := simulate(p, 6*time.Hour, func(n int) time.Duration {
		if n%3 == 0 {
			return 10 * time.Minute
		}
		return 0
	})
	if gave >= 0 || p.GaveUp() {
		t.Fatalf("gave up on a worker that lives 10 minutes every third start (starts %d)", starts)
	}
}

func TestBackoffDoublesToOneMinute(t *testing.T) {
	p := NewRestartPolicy()
	p.GiveUp = 100
	now := time.Unix(1_800_000_000, 0)
	var got []time.Duration
	for i := 0; i < 8; i++ {
		w, _ := p.Ended(now, 0)
		got = append(got, w)
	}
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("waits %v", got)
		}
	}
}

// Failed starts: 2 s doubling to 1 min, 5 min from the tenth on, never the end. Quick ends have a wait of
// their own: a start that works does not shorten it.
func TestStartFailuresGetSlowAndNeverGiveUp(t *testing.T) {
	p := NewRestartPolicy()
	now := time.Unix(1_800_000_000, 0)
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60, 60, 60, 300, 300, 300}
	for i, w := range want {
		if got := p.StartFailed(now); got != w*time.Second || p.GaveUp() || p.MayStart(now.Add(got-1)) || !p.MayStart(now.Add(got)) {
			t.Fatalf("failed start %d: wait %s, want %ds", i+1, got, w)
		}
	}
	p.SessionChanged(now)
	if p.MayStart(now.Add(time.Minute-1)) || !p.MayStart(now.Add(time.Minute)) {
		t.Fatal("another session: the wait is not 1 minute")
	}
	p.SessionChanged(now.Add(30 * time.Second))
	if !p.MayStart(now.Add(time.Minute)) {
		t.Fatal("one more change made the wait longer")
	}
	p.Started()
	if got := p.StartFailed(now); got != p.Min {
		t.Fatalf("after a start that worked: %s", got)
	}
	p.Ended(now, 0)
	p.Started()
	if got, _ := p.Ended(now, 0); got != 2*p.Min {
		t.Fatalf("the second quick end waits %s: a start that worked shortened it", got)
	}
}
