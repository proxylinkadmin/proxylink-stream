// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// Nothing changed: no text, and the signed-in person's own process is not asked, so the notice stays shut.
func TestAPressThatCopiedNothingReadsNothing(t *testing.T) {
	r := newProofRig(t, true)
	k := r.key(t, "Enter", true)
	for i := 0; i < 3; i++ {
		if a := r.get(t, k); !noText(a) || a.CopyKey != k {
			t.Fatalf("question %d: %+v", i, a)
		}
	}
	if n := r.svc.count(); n != 0 {
		t.Fatalf("the clipboard was read %d times", n)
	}
	r.clipSeq.Add(1)
	if a := r.get(t, k); a.Flags != input.ClipChanged || a.CopyKey != k || len(a.Units) == 0 || r.svc.count() != 1 {
		t.Fatalf("after the change: %+v, read %d times", a, r.svc.count())
	}
}

func TestOnlyAFirstKeyDownMayCopy(t *testing.T) {
	down := func(scan uint16, f byte) input.Event {
		return input.Event{Kind: input.KindKey, Scan: scan, Flags: f | input.FlagDown, Down: true}
	}
	for what, c := range map[string]struct {
		ev  input.Event
		yes bool
	}{
		"Enter":                {down(scanEnter, 0), true},
		"Enter that repeats":   {down(scanEnter, input.FlagRepeat), false},
		"Enter that comes up":  {input.Event{Kind: input.KindKey, Scan: scanEnter}, false},
		"a button":             {input.Event{Kind: input.KindButton, Button: 1, Down: true}, true},
		"a button comes up":    {input.Event{Kind: input.KindButton, Button: 1}, false},
		"the wheel":            {input.Event{Kind: input.KindWheel, DY: 120}, false},
		"a text":               {input.Event{Kind: input.KindText, Units: []uint16{'c'}}, false},
		"an extended C":        {down(scanC, input.FlagExtended), false},
		"an extended Space":    {down(scanSpace, input.FlagExtended), false},
		"the number pad's 0":   {down(scanInsert, 0), false},
		"the number pad's dot": {down(scanDelete, 0), false},
	} {
		if mayCopyPress(c.ev) != c.yes {
			t.Errorf("%s: want %v", what, c.yes)
		}
	}
}
