// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"testing"
	"time"
)

// The free PictureCap (the picture's proof was stopped by no line)
// probes the picture's own direction: from the configured want it rises 50%
// a second while the legs are quiet and the picture uses 80% of it, never
// past pictureMax; one leg reading over cuts it to 0.85 x delivered; a
// return to free mode (a re-probe) starts again from the want.
func TestFreePictureCapProbes(t *testing.T) {
	var p PictureCap
	now := time.Unix(0, 0)
	c := 0
	step := func(used int, quiet, over, free bool) int {
		now = now.Add(100 * time.Millisecond)
		c = p.StepFree(now, true, 300_000, 1_500_000, 4_000_000, used, quiet, over, true, !quiet, free)
		return c
	}
	if step(100_000, true, false, true); c != 1_500_000 {
		t.Fatalf("a still screen's proof: the cap starts at the want: %d", c)
	}
	for i := 0; i < 20; i++ {
		step(100_000, true, false, true)
	}
	if c != 1_500_000 {
		t.Fatalf("a still screen (using little of it) must not lift a free cap: %d", c)
	}
	n := 0
	for c < 4_000_000 && n < 100 {
		step(int(0.9*float64(c)), true, false, true)
		n++
	}
	if c != 4_000_000 || n > 30 {
		t.Fatalf("filling it on quiet legs: %d after %d steps (50%%/s: 1.5M to 4M in about 2.4 s)", c, n)
	}
	if step(3_000_000, false, true, true); c != 2_550_000 {
		t.Fatalf("leg congestion: 0.85 x delivered: %d", c)
	}
	step(2_000_000, true, false, false) // the controller marked the line
	p.Reprobe(1_500_000)                // and forgot it: a re-probe
	step(2_000_000, true, false, true)
	if c > 1_600_000 {
		t.Fatalf("a re-probe starts from the want (one step of 50%%/s past it at most): %d", c)
	}
	// Step (the old entry point) never rises by itself
	var q PictureCap
	now = time.Unix(100, 0)
	for i := 0; i < 50; i++ {
		now = now.Add(100 * time.Millisecond)
		c = q.Step(now, true, 300_000, 1_500_000, 4_000_000, 1_450_000, true, false)
	}
	if c != 1_500_000 {
		t.Fatalf("Step (not free) rose by itself: %d", c)
	}
}
