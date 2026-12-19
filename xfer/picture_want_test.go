// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"testing"
	"time"
)

// The picture's want grows only on its own direction's
// proof: from what it proved, never by itself, back toward that proof at
// most 8% a second after a leg congests.
func TestFiles3PictureCap(t *testing.T) {
	var p PictureCap
	now := time.Unix(0, 0)
	proven := 2_600_000
	step := func(active bool, used int, quiet, over bool) int {
		now = now.Add(100 * time.Millisecond)
		return p.Step(now, active, proven, 1_500_000, 4_000_000, used, quiet, over)
	}
	if c := step(true, 2_400_000, false, false); c != 2_600_000 {
		t.Fatalf("a transfer starts from what the picture's direction proved: %d", c)
	}
	c := 0
	for i := 0; i < 50; i++ {
		c = step(true, int(0.9*float64(max(c, 2_600_000))), true, false) // filling it on quiet legs
	}
	if c != 2_600_000 {
		t.Fatalf("the cap rose by itself past the proof (an earlier rule's 50%%/s): %d", c)
	}
	if c = step(true, 2_000_000, false, true); c != 1_700_000 {
		t.Fatalf("leg congestion: the cap must fall to 0.85 x delivered: %d", c)
	}
	for i := 0; i < 10; i++ {
		c = step(true, 1_600_000, true, false)
	}
	if c < 1_800_000 || c > 1_850_000 {
		t.Fatalf("one second after the cut the cap is %d (8%%/s from 1.7M: about 1.84M)", c)
	}
	for i := 0; i < 100; i++ {
		c = step(true, 2_400_000, true, false)
	}
	if c != 2_600_000 {
		t.Fatalf("back to the proof and not past it: %d", c)
	}
	proven = 4_000_000 // the picture proved more (the controller says so)
	for i := 0; i < 100; i++ {
		c = step(true, 3_600_000, true, false)
	}
	if c != 4_000_000 {
		t.Fatalf("a picture whose direction proved 4M is capped at %d", c)
	}
	if c = step(true, 500_000, false, true); c != 1_500_000 {
		t.Fatalf("the cap fell under the configured want: %d", c)
	}
	if c = step(false, 0, true, false); c != 4_000_000 {
		t.Fatalf("no transfer: no cap, %d", c)
	}
	proven = 2_600_000
	if c = step(true, 0, true, false); c != 2_600_000 {
		t.Fatalf("a new transfer starts from the proof again: %d", c)
	}
}

// Allocate (the earlier rule) is unchanged: a lossy step may
// still take files under their floor; AllocateFlow keeps the floor unless
// starved.
func TestFiles3AllocateKeepsTheOldRuleAllocateFlowKeepsTheFloor(t *testing.T) {
	var a, b Split
	now := time.Unix(0, 0)
	for i := 0; i < 6; i++ {
		now = now.Add(100 * time.Millisecond)
		_, fa := a.Allocate(now, 1_400_000, 1_500_000, 80_000, true)
		_, fb := b.AllocateFlow(now, 1_400_000, 1_500_000, 80_000, true, false)
		if fb < FileFloor {
			t.Fatalf("step %d: AllocateFlow gave files %d under their floor", i, fb)
		}
		if i == 5 && fa >= FileFloor {
			t.Fatalf("Allocate no longer cuts files under their floor on loss: %d", fa)
		}
	}
}
