// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"math/rand"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
)

var (
	wReady = pcstatus.Word{Ready: true, QuickEnds: 0, Healthy: 60}
	wNot   = pcstatus.Word{Ready: false, QuickEnds: 0, Healthy: 60}
)

func TestTheFirstWordIsSaidAsItIs(t *testing.T) {
	for _, w := range []pcstatus.Word{wReady, wNot, notKnown} {
		var p Pacer
		if got, again := p.Next(time.Unix(1_800_000_000, 0), w); got != w || again != 0 {
			t.Errorf("%+v said as %+v, again %s", w, got, again)
		}
	}
}

func TestReadyTakenBackIsNeverHeld(t *testing.T) {
	var p Pacer
	now := time.Unix(1_800_000_000, 0)
	p.Next(now, wReady)
	if got, _ := p.Next(now.Add(time.Millisecond), wNot); got != wNot {
		t.Fatalf("said %+v right after ready was lost", got)
	}
	// and again after a ready that had to wait for its gap
	if got, again := p.Next(now.Add(time.Second), wReady); got != wNot || again <= 0 {
		t.Fatalf("ready said again within the gap: %+v (again %s)", got, again)
	}
	if got, _ := p.Next(now.Add(time.Millisecond+ChangeGap), wReady); got != wReady {
		t.Fatalf("ready not said after the gap: %+v", got)
	}
	if got, _ := p.Next(now.Add(2*time.Millisecond+ChangeGap), notKnown); got != notKnown {
		t.Fatalf("said %+v right after ready was lost the second time", got)
	}
}

func TestAReadyWordWithNewNumbersIsNotReadyUntilTheGap(t *testing.T) {
	var p Pacer
	now := time.Unix(1_800_000_000, 0)
	p.Next(now, wReady)
	want := pcstatus.Word{Ready: true, QuickEnds: 2, Healthy: 60}
	got, again := p.Next(now.Add(time.Second), want)
	if got.Ready || got.QuickEnds != 2 || again <= 0 {
		t.Fatalf("said %+v (again %s)", got, again)
	}
	if got, _ := p.Next(now.Add(time.Second+ChangeGap), want); got != want {
		t.Fatalf("after the gap: %+v", got)
	}
}

// A new worker connects before its checks have run. Its first ready goes out the moment it holds, once
// per connection; every later one waits.
func TestTheFirstReadyOfAConnectionIsNotHeld(t *testing.T) {
	var p Pacer
	now := time.Unix(1_800_000_000, 0)
	p.Next(now, notKnown)
	now = now.Add(2 * time.Second)
	if got, again := p.Next(now, wReady); got != wReady || again != 0 {
		t.Fatalf("the first ready: said %+v, again %s", got, again)
	}
	p.Next(now.Add(time.Second), wNot)
	if got, again := p.Next(now.Add(2*time.Second), wReady); got != wNot || again != ChangeGap-time.Second {
		t.Fatalf("the second ready: said %+v, again %s", got, again)
	}
}

func TestAHeldChangeSaysWhenItMayGo(t *testing.T) {
	var p Pacer
	now := time.Unix(1_800_000_000, 0)
	p.Next(now, wReady)
	p.Next(now, wNot)
	got, again := p.Next(now.Add(10*time.Second), wReady)
	if got != wNot || again != ChangeGap-10*time.Second {
		t.Fatalf("said %+v, again %s", got, again)
	}
}

// Whatever the tracker does, and however often a keep-alive is sent: (1) the word said is never
// ready unless the tracker's word at that moment is the same ready word, and (2) no minute holds
// more than 5 changes (ingest ends the connection above 6).
func TestAFlappingTrackerNeverSaysReadyWronglyNorFloods(t *testing.T) {
	rng := rand.New(rand.NewSource(839))
	words := []pcstatus.Word{wReady, wNot, notKnown, {Ready: true, QuickEnds: 1, Healthy: 60}, {Ready: false, QuickEnds: 3, Healthy: 60}, {Ready: true, QuickEnds: 0, Healthy: 120}}
	for run := 0; run < 200; run++ {
		var p Pacer
		now := time.Unix(1_800_000_000, 0)
		var said pcstatus.Word
		var changes []time.Time
		first := true
		for i := 0; i < 3000; i++ {
			now = now.Add(time.Duration(rng.Intn(2500)) * time.Millisecond)
			want := words[rng.Intn(len(words))]
			if run%2 == 1 { // the plain flap: ready, not ready, ready, ...
				want = words[i%2]
			}
			got, _ := p.Next(now, want)
			if got.Ready && got != want {
				t.Fatalf("run %d: said %+v while the tracker holds %+v", run, got, want)
			}
			if first || got != said {
				changes = append(changes, now)
			}
			first, said = false, got
		}
		for i := range changes {
			n := 0
			for _, c := range changes[i:] {
				if c.Sub(changes[i]) < time.Minute {
					n++
				}
			}
			if n > 5 {
				t.Fatalf("run %d: %d changes within a minute", run, n)
			}
		}
	}
}
