// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// Device signals: ONE healthy mark (the restart policy's, the word's default) and one upper bound.
func TestTheHealthyMarkIsOneConstant(t *testing.T) {
	if got := NewRestartPolicy().Healthy; got != pcready.HealthySeconds*time.Second {
		t.Fatalf("the restart policy's healthy mark is %s, pcready says %d s", got, pcready.HealthySeconds)
	}
	if svcpipe.MaxHealthy != pcstatus.MaxHealthy {
		t.Fatalf("svcpipe.MaxHealthy %d, pcstatus.MaxHealthy %d", svcpipe.MaxHealthy, pcstatus.MaxHealthy)
	}
}

func TestTheBoardBeforeAnyWorkerCannotSay(t *testing.T) {
	var b HealthBoard
	if q, h := b.Answer(time.Unix(1_800_000_000, 0)); q != -1 || h != 0 {
		t.Fatalf("an empty board said %d, %d", q, h)
	}
}

// The board follows the restart policy's own rule for the worker that asks: the count as published until that
// worker has lived the healthy mark, 0 from then on.
func TestTheBoardSaysTheCountUntilTheWorkerIsHealthy(t *testing.T) {
	var b HealthBoard
	t0 := time.Unix(1_800_000_000, 0)
	b.Publish(3, t0, time.Minute)
	for _, c := range []struct {
		after time.Duration
		quick int
	}{{0, 3}, {time.Second, 3}, {59 * time.Second, 3}, {time.Minute, 0}, {time.Hour, 0}} {
		if q, h := b.Answer(t0.Add(c.after)); q != c.quick || h != 60 {
			t.Errorf("after %s: %d quick ends, mark %d s; want %d, 60", c.after, q, h, c.quick)
		}
	}
	if q, h := b.Answer(t0.Add(-time.Second)); q != -1 || h != 0 {
		t.Errorf("a clock behind the start said %d, %d", q, h)
	}
	// the next worker: the count the policy holds then, from its own start
	b.Publish(4, t0.Add(2*time.Hour), time.Minute)
	if q, _ := b.Answer(t0.Add(2*time.Hour + 30*time.Second)); q != 4 {
		t.Errorf("the next worker reads %d quick ends, want 4", q)
	}
}

// The board beside the policy, driven as Execute drives them: six workers that die at once.
func TestTheBoardPublishesWhatThePolicyCounts(t *testing.T) {
	p := NewRestartPolicy()
	var b HealthBoard
	now := time.Unix(1_800_000_000, 0)
	for i := 0; !p.GaveUp(); i++ {
		for !p.MayStart(now) {
			now = now.Add(2 * time.Second)
		}
		b.Publish(p.Quick(), now, p.Healthy)
		if q, _ := b.Answer(now.Add(time.Second)); q != i {
			t.Fatalf("worker %d reads %d quick ends", i, q)
		}
		now = now.Add(time.Second)
		p.Ended(now, time.Second)
	}
	if p.Quick() != p.GiveUp {
		t.Fatalf("gave up at %d", p.Quick())
	}
}

// A worker that ended itself because a session HUNG (exit 3) usually
// lived long past the healthy mark, so the restart policy counts nothing; before the fix the next worker knew
// nothing and said ready a minute later, for ever. The service counts such ends on the board.
func TestAHungWorkerIsCountedOnTheBoardAndIsNoQuickEnd(t *testing.T) {
	p := NewRestartPolicy()
	var b HealthBoard
	now := time.Unix(1_800_000_000, 0)
	for i := 1; i <= 3; i++ {
		b.Publish(p.Quick(), now, p.Healthy)
		now = now.Add(5 * time.Minute)
		line := WorkerEnded(p, &b, now, 5*time.Minute, svcpipe.ExitHung)
		if b.HungInARow() != i || p.Quick() != 0 || !p.MayStart(now) {
			t.Fatalf("after %d hung workers: board %d, quick %d, may start %v (%s)", i, b.HungInARow(), p.Quick(), p.MayStart(now), line)
		}
	}
	// any other end, of any age, neither counts as hung nor forgets the count
	WorkerEnded(p, &b, now.Add(time.Hour), time.Hour, 1)
	WorkerEnded(p, &b, now.Add(time.Hour), time.Second, 0)
	if b.HungInARow() != 3 || p.Quick() != 1 {
		t.Fatalf("after two other ends: hung %d, quick %d", b.HungInARow(), p.Quick())
	}
	// only the worker's word that a session sent frames and ended clean forgets it
	b.Proved()
	if b.HungInARow() != 0 {
		t.Fatal("a proved session did not clear the count")
	}
}

// Not one of the restart policy's six: workers that hang within the healthy mark wait the backoff, but the
// service never stops itself for them (six hung sessions must not need a visit).
func TestHungWorkersNeverStopTheService(t *testing.T) {
	p := NewRestartPolicy()
	var b HealthBoard
	now := time.Unix(1_800_000_000, 0)
	var waits []time.Duration
	for i := 0; i < 20; i++ {
		t0 := now
		for !p.MayStart(now) {
			now = now.Add(time.Second)
		}
		waits = append(waits, now.Sub(t0))
		now = now.Add(20 * time.Second)
		WorkerEnded(p, &b, now, 20*time.Second, svcpipe.ExitHung)
		if p.GaveUp() || p.Quick() != 0 {
			t.Fatalf("hung worker %d: gave up %v, quick %d", i+1, p.GaveUp(), p.Quick())
		}
	}
	if waits[1] != 2*time.Second || waits[2] != 4*time.Second || waits[19] != time.Minute {
		t.Fatalf("the waits before each start: %v (want 2 s doubling to 1 min: never a tight loop)", waits)
	}
	if b.HungInARow() != 20 {
		t.Fatalf("board %d", b.HungInARow())
	}
	for i := 0; i < 300; i++ {
		b.Hung()
	}
	if b.HungInARow() != 255 {
		t.Fatalf("the count is capped at 255, got %d", b.HungInARow())
	}
}

// A PC that ends as "stuck" again and again is seen in service.log. The count is for the
// log only: it holds nothing off, and neither a proved session nor another end forgets it.
func TestStuckEndsAreCountedInTheServiceLog(t *testing.T) {
	p := NewRestartPolicy()
	var b HealthBoard
	now := time.Unix(1_800_000_000, 0)
	for i, want := range []string{"1 such end since the service started", "2 such ends since", "3 such ends since"} {
		l := WorkerEnded(p, &b, now, time.Hour, svcpipe.ExitStuck)
		if !strings.Contains(l, want) || !strings.Contains(l, "not counted as a hang") || b.HungInARow() != 0 || p.Quick() != 0 {
			t.Fatalf("end %d: %s", i+1, l)
		}
		b.Proved()
		WorkerEnded(p, &b, now, time.Hour, 0)
	}
}

// The first hang holds nothing and the line says so; a worker that ended because a session did
// not end in time, with no call hung (exit 4), is not counted as hung.
func TestTheFirstHangAndAStuckEndSayWhatTheyAre(t *testing.T) {
	p := NewRestartPolicy()
	var b HealthBoard
	now := time.Unix(1_800_000_000, 0)
	if l := WorkerEnded(p, &b, now, time.Hour, svcpipe.ExitStuck); b.HungInARow() != 0 || p.Quick() != 0 || !strings.Contains(l, "not counted as a hang") {
		t.Fatalf("board %d: %s", b.HungInARow(), l)
	}
	if l := WorkerEnded(p, &b, now, time.Hour, svcpipe.ExitHung); !strings.Contains(l, "holds nothing off") {
		t.Fatal(l)
	}
	if l := WorkerEnded(p, &b, now, time.Hour, svcpipe.ExitHung); !strings.Contains(l, "2 hung in a row") || !strings.Contains(l, "holds ready off") {
		t.Fatal(l)
	}
}
