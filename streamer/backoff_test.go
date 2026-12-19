// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"math/rand"
	"testing"
	"time"
)

func sched(r func(int64) int64) *Backoff {
	return &Backoff{Min: DefaultBackoffMin, Max: DefaultBackoffMax, StableAfter: DefaultStableAfter, Rand: r}
}

func top(n int64) int64 { return n - 1 } // the longest wait the jitter allows
func low(int64) int64   { return 0 }     // the shortest

// A measured run on a test PC: relay sessions of ~20 s, each ended by the
// relay going away. Before: up to 88 s to the next dial. Now: never over 2 s.
func TestRelayRestartAfterAStableConnectionIsQuick(t *testing.T) {
	for _, r := range []func(int64) int64{top, low} {
		b := sched(r)
		for i := 0; i < 20; i++ {
			w := b.Next(20 * time.Second)
			if w < time.Second || w > 2*time.Second {
				t.Fatalf("session %d: wait %s", i, w)
			}
		}
	}
}

func TestFailuresDoubleToFifteenSeconds(t *testing.T) {
	b := sched(top)
	want := []time.Duration{2, 4, 8, 15, 15, 15}
	for i, w := range want {
		if got := b.Next(0); got != w*time.Second {
			t.Fatalf("failure %d: %s, want %s", i, got, w*time.Second)
		}
	}
	b = sched(low)
	wantLow := []time.Duration{1000, 2000, 4000, 7500, 7500}
	for i, w := range wantLow {
		if got := b.Next(0); got != w*time.Millisecond {
			t.Fatalf("failure %d: %s, want %s", i, got, w*time.Millisecond)
		}
	}
}

func TestShortConnectionsDoNotReset(t *testing.T) {
	// a relay that takes the handshake and drops the PC at once must not get
	// a tight loop
	b := sched(low)
	b.Next(0)
	b.Next(0)
	if w := b.Next(time.Second); w != 4*time.Second {
		t.Fatalf("a 1 s connection reset the schedule: %s", w)
	}
	if w := b.Next(10 * time.Second); w != time.Second {
		t.Fatalf("a 10 s connection did not: %s", w)
	}
}

func TestNeverOverTheBoundNeverUnderHalf(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := sched(r.Int63n)
	for i := 0; i < 100000; i++ {
		var up time.Duration
		switch r.Intn(3) {
		case 1:
			up = time.Duration(r.Int63n(int64(20 * time.Second)))
		}
		w := b.Next(up)
		if w > DefaultBackoffMax || w < b.Ceiling()/2 || w < DefaultBackoffMin/2 {
			t.Fatalf("step %d: wait %s, ceiling %s", i, w, b.Ceiling())
		}
	}
}

// Many PCs that lost one relay at the same instant come back spread out: in
// any 100 ms of the first second after the shortest wait, at most a few
// percent of them.
func TestManyPCsSpread(t *testing.T) {
	const n = 10000
	r := rand.New(rand.NewSource(2))
	buckets := map[int]int{}
	for i := 0; i < n; i++ {
		b := sched(r.Int63n)
		w := b.Next(time.Hour)
		buckets[int(w/(100*time.Millisecond))]++
	}
	for k, c := range buckets {
		if k < 10 || k > 20 {
			t.Fatalf("a wait outside 1-2 s: bucket %d", k)
		}
		if c > n/10*2 {
			t.Fatalf("bucket %d holds %d of %d", k, c, n)
		}
	}
}

func early(r func(int64) int64) *Backoff {
	b := sched(r)
	b.EarlyWithin, b.EarlyAfter, b.EarlyMin, b.EarlyMax = DefaultEarlyWithin, DefaultEarlyAfter, DefaultEarlyMin, DefaultEarlyMax
	return b
}

// The server ends every connection a moment after the handshake (a word it
// refuses; a second streamer with the same key). Before: a redial every 7.5 to 15 s for ever.
func TestEarlyClosesByThePeerGrowToMinutes(t *testing.T) {
	b := early(top)
	want := []time.Duration{2 * time.Second, 4 * time.Second, // the first two: the ordinary schedule
		time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := b.NextEnded(300*time.Millisecond, true); got != w {
			t.Fatalf("early close %d: next dial in %s, want %s", i+1, got, w)
		}
	}
	if n, c := b.Early(); n != len(want) || c != 15*time.Minute {
		t.Fatalf("%d in a row, ceiling %s", n, c)
	}
	b = early(low) // never under half the ceiling
	for i := 0; i < 12; i++ {
		b.NextEnded(40*time.Second, true) // 40 s: past StableAfter, still under the healthy mark
	}
	if got := b.NextEnded(40*time.Second, true); got != 7*time.Minute+30*time.Second {
		t.Fatalf("the shortest wait at the ceiling: %s", got)
	}
}

// An ordinary drop keeps today's schedule whatever its length, and so does a failed dial: only a
// close by the PEER soon after the handshake counts.
func TestALostConnectionAndAFailedDialKeepTheQuickSchedule(t *testing.T) {
	b := early(top)
	for i := 0; i < 50; i++ {
		if w := b.NextEnded(300*time.Millisecond, false); w > 15*time.Second {
			t.Fatalf("a connection that was LOST after 300 ms, time %d: %s", i, w)
		}
		if w := b.NextEnded(0, false); w > 15*time.Second {
			t.Fatalf("a failed dial, time %d: %s", i, w)
		}
	}
	if n, _ := b.Early(); n != 0 {
		t.Fatalf("%d early closes counted with no close by the peer", n)
	}
	// a relay restart: the peer closes connections that lived long. 1 to 2 s, as before
	for i := 0; i < 20; i++ {
		if w := b.NextEnded(5*time.Minute, true); w > 2*time.Second {
			t.Fatalf("relay restart %d: %s", i, w)
		}
	}
}

// Only a connection that lived the healthy mark ends it; a failed dial or a loss in between does
// not, and the wait after those is the ordinary one (the server may just be back).
func TestOnlyAHealthyConnectionEndsTheSlowRedial(t *testing.T) {
	b := early(top)
	for i := 0; i < 5; i++ {
		b.NextEnded(time.Second, true)
	}
	if w := b.NextEnded(0, false); w > 15*time.Second {
		t.Fatalf("a failed dial while slow: %s", w)
	}
	if w := b.NextEnded(20*time.Second, false); w > 15*time.Second {
		t.Fatalf("a loss while slow: %s", w)
	}
	if w := b.NextEnded(time.Second, true); w != 8*time.Minute {
		t.Fatalf("the next early close after a failed dial and a loss: %s, want 8 min (still in a row)", w)
	}
	if w := b.NextEnded(61*time.Second, true); w != 2*time.Second {
		t.Fatalf("after a connection that lived 61 s: %s", w)
	}
	if n, c := b.Early(); n != 0 || c != 0 {
		t.Fatalf("not reset: %d %s", n, c)
	}
	if w := b.NextEnded(time.Second, true); w > 15*time.Second {
		t.Fatalf("the first early close after a healthy connection: %s", w)
	}
}

// The rule is off in a Backoff that does not set it (every caller before this change).
func TestWithoutTheEarlyRuleNextEndedIsNext(t *testing.T) {
	b := sched(top)
	for i := 0; i < 10; i++ {
		if w := b.NextEnded(time.Second, true); w > 15*time.Second {
			t.Fatal(w)
		}
	}
}

// A handshake during which the server closes the connection (a device it
// does not know; or ingest cannot ask the ProxyLink server) redialled every 7.5 to 15 s for ever. The slow
// ceiling starts at the TENTH in a row (DefaultRefusedAfter), not the third as for early closes:
// the ninth redial is still on the fast ceiling, the tenth on the slow one.
func TestRefusedHandshakesGoSlowFromTheTenth(t *testing.T) {
	if DefaultRefusedAfter != 10 || DefaultEarlyAfter != 3 {
		t.Fatalf("refused handshakes go slow from the %dth, early closes from the %dth", DefaultRefusedAfter, DefaultEarlyAfter)
	}
	b := early(top)
	b.RefusedAfter = DefaultRefusedAfter
	fast := []time.Duration{2, 4, 8, 15, 15, 15, 15, 15, 15}
	var sum time.Duration
	for i, w := range fast {
		got := b.NextRefused()
		if got != w*time.Second {
			t.Fatalf("refused handshake %d: next dial in %s, want %s (the fast ceiling)", i+1, got, w*time.Second)
		}
		sum += got
	}
	if sum != 104*time.Second {
		t.Fatalf("nine refusals take at most %s, want 104 s", sum)
	}
	if n, c := b.Refused(); n != 9 || c != 0 {
		t.Fatalf("after nine: %d in a row, slow ceiling %s", n, c)
	}
	for i, w := range []time.Duration{1, 2, 4, 8, 15, 15} {
		if got := b.NextRefused(); got != w*time.Minute {
			t.Fatalf("refused handshake %d: next dial in %s, want %s (the slow ceiling)", 10+i, got, w*time.Minute)
		}
		// a failed dial or a handshake that timed out in between neither counts nor resets
		if got := b.NextEnded(0, false); got > 15*time.Second {
			t.Fatalf("a failed dial after refused handshake %d waits %s", 10+i, got)
		}
	}
	if n, _ := b.Early(); n != 0 {
		t.Fatalf("refused handshakes were counted as %d early closes", n)
	}
	// a handshake the server took (a connection that came up, however short) resets the count:
	// nine more are fast again
	b.NextEnded(time.Second, false)
	if n, c := b.Refused(); n != 0 || c != 0 {
		t.Fatalf("after a connection came up: %d in a row, ceiling %s", n, c)
	}
	for i := 0; i < 9; i++ {
		if got := b.NextRefused(); got > 15*time.Second {
			t.Fatalf("refusal %d after the reset waits %s", i+1, got)
		}
	}
	if got := b.NextRefused(); got != time.Minute {
		t.Fatalf("the tenth after the reset: %s", got)
	}
	// early closes AFTER a handshake keep the third (finding 4), whatever RefusedAfter says
	e := early(top)
	e.RefusedAfter = DefaultRefusedAfter
	e.NextEnded(time.Second, true)
	e.NextEnded(time.Second, true)
	if got := e.NextEnded(time.Second, true); got != time.Minute {
		t.Fatalf("the third early close: %s, want 1 min", got)
	}
	// with the rule off there is no slow wait
	off := sched(top)
	for i := 0; i < 20; i++ {
		if got := off.NextRefused(); got > 15*time.Second {
			t.Fatalf("rule off: %s", got)
		}
	}
}
