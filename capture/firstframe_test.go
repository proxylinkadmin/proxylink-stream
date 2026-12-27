// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "testing"

func TestTheFirstFrameAfterABuildIsAlwaysKept(t *testing.T) {
	for _, c := range []struct {
		fresh bool
		t     int64
		want  bool
	}{
		{true, 0, true},   // a still secure screen right after the switch
		{true, 5, true},   // a first frame that presented
		{false, 0, false}, // later: only the pointer moved
		{false, 9, true},  // later: a new picture
	} {
		if got := keepFrame(c.fresh, c.t); got != c.want {
			t.Fatalf("keepFrame(%v, %d) = %v", c.fresh, c.t, got)
		}
	}
}
