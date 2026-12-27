// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winproc

import "testing"

func TestOutsideMayHelp(t *testing.T) {
	for _, c := range []struct{ made, inOther, denied, callerInJob, want bool }{
		{false, false, true, true, true},   // measured on Windows 11: CreateProcessAsUser itself is refused
		{false, false, true, false, false}, // denied for another reason: once is enough
		{false, false, false, true, false}, // another error: a job is not why
		{true, true, true, true, true},     // made in the other job, and ours was refused
		{true, false, true, true, false},   // made outside any job: nothing to leave
	} {
		if got := outsideMayHelp(c.made, c.inOther, c.denied, func() bool { return c.callerInJob }); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
