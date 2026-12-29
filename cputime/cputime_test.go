// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package cputime

import (
	"testing"
	"time"
)

func TestUsedCountsWorkAndNotWaiting(t *testing.T) {
	a := Used()
	for t0, x := time.Now(), 0; time.Since(t0) < 200*time.Millisecond; x++ {
	}
	b := Used()
	time.Sleep(200 * time.Millisecond)
	c := Used()
	if b-a < 50*time.Millisecond || c-b > 100*time.Millisecond {
		t.Fatalf("200 ms of work are %v, 200 ms of waiting %v", b-a, c-b)
	}
}
