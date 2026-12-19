// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"testing"
	"time"
)

// After a lossy pause files come back ADDITIVELY from 0,
// not at the full rate. The cut used to rise by 0.05 every step also while
// paused in the Hold, so by the end of the Hold it was 1 (measured:
// 2,350,000 bits/s on the first step back, cut 1.00).
func TestFilesReturnAdditivelyAfterALossyPause(t *testing.T) {
	s := &Split{}
	at := time.Unix(0, 0)
	const est, want, used = 3_000_000, 1_500_000, 200_000
	_, full := s.Allocate(at, est, want, used, false)
	if full < 2_000_000 {
		t.Fatalf("the clean rate %d", full)
	}
	f := 0
	for i := 0; i < 8; i++ {
		at = at.Add(100 * time.Millisecond)
		_, f = s.Allocate(at, est, want, used, true)
	}
	if f != 0 {
		t.Fatalf("files %d after 8 lossy steps", f)
	}
	steps := 0
	for f == 0 && steps < 100 {
		at = at.Add(100 * time.Millisecond)
		steps++
		_, f = s.Allocate(at, est, want, used, false)
	}
	if f == 0 {
		t.Fatal("files never came back")
	}
	if time.Duration(steps)*100*time.Millisecond < Hold {
		t.Fatalf("files back after %d steps, before the Hold", steps)
	}
	if f > full/5 {
		t.Fatalf("first step back %d of a clean %d: not additive from 0", f, full)
	}
	prev := f
	for i := 0; i < 5; i++ {
		at = at.Add(100 * time.Millisecond)
		_, f = s.Allocate(at, est, want, used, false)
		if f < prev || f > prev+full/10 {
			t.Fatalf("step %d back: %d after %d (clean %d)", i+2, f, prev, full)
		}
		prev = f
	}
	// a loss during the Hold restarts it
	s = &Split{}
	at = at.Add(time.Hour)
	for i := 0; i < 8; i++ {
		at = at.Add(100 * time.Millisecond)
		s.Allocate(at, est, want, used, true)
	}
	for i := 0; i < 20; i++ {
		at = at.Add(100 * time.Millisecond)
		s.Allocate(at, est, want, used, false)
	}
	at = at.Add(100 * time.Millisecond)
	s.Allocate(at, est, want, used, true)
	for i := 0; i < 20; i++ {
		at = at.Add(100 * time.Millisecond)
		if _, f = s.Allocate(at, est, want, used, false); f != 0 {
			t.Fatalf("files %d %d ms after a loss inside the Hold", f, (i+1)*100)
		}
	}
}
