// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"strings"
	"testing"
	"time"
)

var t0s = time.Unix(1_800_000_000, 0)

// flapSim drives SessionPolicy (and the RestartPolicy beside it) exactly
// as Execute does: a tick every 2 s, the session read, a worker ended at once
// when the session moved, a new one started when both policies allow. flip
// decides, each tick, whether the attacker moves the console session now
// (given whether a worker is running and since how many ticks). Returns the
// start times.
func flapSim(span time.Duration, flip func(running bool, ticksUp int) bool) []time.Duration {
	sp, rp := NewSessionPolicy(), NewRestartPolicy()
	sid := uint32(1)
	var running bool
	var wsid uint32
	up := 0
	var starts []time.Duration
	for el := time.Duration(0); el <= span; el += 2 * time.Second {
		now := t0s.Add(el)
		if flip(running, up) {
			sid = 3 - sid // 1 <-> 2
		}
		sp.Seen(now, sid)
		if running && wsid != sid {
			sp.Ended(now, wsid, sid)
			running = false
		}
		if running {
			up++
		}
		if !running && sid != NoSession && rp.MayStart(now) && sp.MayStart(now, sid) {
			running, wsid, up = true, sid, 0
			starts = append(starts, el)
		}
	}
	return starts
}

func TestSessionFirstSessionStartsAtOnce(t *testing.T) {
	p := NewSessionPolicy()
	p.Seen(t0s, 1)
	if !p.MayStart(t0s, 1) {
		t.Fatal("the boot start must not wait")
	}
}

func TestSessionChangeWaitsToSettle(t *testing.T) {
	p := NewSessionPolicy()
	p.Seen(t0s, 1)
	now := t0s.Add(10 * time.Second)
	p.Seen(now, 2)
	ok, line := p.Ended(now, 1, 2)
	if !ok || !strings.Contains(line, "1 -> 2") {
		t.Fatalf("one line per free change: %v %q", ok, line)
	}
	if p.MayStart(now, 2) || p.MayStart(now.Add(2*time.Second), 2) {
		t.Fatal("started before the session settled")
	}
	if !p.MayStart(now.Add(3*time.Second), 2) {
		t.Fatal("not started once settled")
	}
	if p.MayStart(now.Add(3*time.Second), 1) {
		t.Fatal("may only start in the session it saw")
	}
}

func TestSessionNoneIsSaid(t *testing.T) {
	p := NewSessionPolicy()
	p.Seen(t0s, 1)
	_, line := p.Ended(t0s.Add(time.Second), 1, NoSession)
	if !strings.Contains(line, "1 -> none") {
		t.Fatalf("%q", line)
	}
}

// A session that moves faster than Settle never gets a worker: nothing is
// created at all.
func TestSessionFlapFasterThanSettleStartsNothing(t *testing.T) {
	starts := flapSim(time.Hour, func(bool, int) bool { return true }) // every 2 s tick
	if len(starts) != 1 || starts[0] != 0 {
		t.Fatalf("only the boot start expected, got %v", starts)
	}
}

// The worst case: the attacker moves the session the moment a worker exists,
// and waits for the settle otherwise. Bounded: about 8 starts in the first
// ten minutes, then one per HoldMax.
func TestSessionWorstFlapperIsBounded(t *testing.T) {
	starts := flapSim(2*time.Hour, func(running bool, up int) bool { return running && up >= 1 })
	if len(starts) > 35 {
		t.Fatalf("%d starts in 2 h: %v", len(starts), starts)
	}
	first10 := 0
	for _, s := range starts {
		if s < 10*time.Minute {
			first10++
		}
	}
	if first10 > 9 {
		t.Fatalf("%d starts in the first 10 min: %v", first10, starts)
	}
	// After the ramp, never closer than HoldMax (5 min) apart.
	for i := 1; i < len(starts); i++ {
		if starts[i] > 15*time.Minute && starts[i]-starts[i-1] < 5*time.Minute {
			t.Fatalf("starts %s and %s are closer than 5 min after the ramp", starts[i-1], starts[i])
		}
	}
	// And it never gives up: the last start is in the last 10 minutes.
	if last := starts[len(starts)-1]; last < 2*time.Hour-10*time.Minute {
		t.Fatalf("stopped starting workers at %s", last)
	}
	t.Logf("worst flapper: %d starts in 2 h, %d in the first 10 min", len(starts), first10)
}

// Under the earlier rule the same flapper got a SYSTEM process every 4 s; the old rule,
// written out, for the record of what changed.
func TestSessionOldRuleWouldHaveChurned(t *testing.T) {
	starts := 0
	sid, wsid, running := uint32(1), uint32(0), false
	for el := time.Duration(0); el <= time.Hour; el += 2 * time.Second {
		if running {
			sid = 3 - sid
		}
		if running && wsid != sid {
			running = false
		}
		if !running {
			running, wsid = true, sid
			starts++
		}
	}
	if starts < 900 {
		t.Fatalf("the old rule's churn was %d an hour", starts)
	}
}

// A person who switches user a few times an hour is never held.
func TestSessionNormalUseIsNeverHeld(t *testing.T) {
	p := NewSessionPolicy()
	p.Seen(t0s, 1)
	sid := uint32(1)
	for i := 1; i <= 6; i++ {
		now := t0s.Add(time.Duration(i) * 10 * time.Minute)
		from := sid
		sid = 3 - sid
		p.Seen(now, sid)
		p.Ended(now, from, sid)
		if p.Hold(now) != 0 {
			t.Fatalf("held after change %d", i)
		}
		if !p.MayStart(now.Add(3*time.Second), sid) {
			t.Fatalf("change %d not started after settling", i)
		}
	}
}

// Hold doubles from HoldMin to HoldMax and Quiet forgets it.
func TestSessionHoldDoublesAndQuietForgets(t *testing.T) {
	p := NewSessionPolicy()
	p.Seen(t0s, 1)
	now := t0s
	var holds []time.Duration
	for i := 0; i < 10; i++ {
		now = now.Add(time.Second)
		p.Ended(now, 1, 2)
		holds = append(holds, p.Hold(now))
	}
	want := []time.Duration{0, 0, 0, 15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i := range want {
		if holds[i] != want[i] {
			t.Fatalf("holds %v, want %v", holds, want)
		}
	}
	later := now.Add(16 * time.Minute)
	p.Ended(later, 1, 2)
	if p.Hold(later) != 0 {
		t.Fatal("15 min of quiet must forget the hold")
	}
}
