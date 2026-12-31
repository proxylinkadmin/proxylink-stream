// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import "testing"

func TestOnlySleepAndWakingAreSleep(t *testing.T) {
	for event, want := range map[uint32]bool{4: true, 6: true, 7: false, 0x12: true, 9: false, 0xA: false, 0x8013: false} {
		if sleepsOrWoke(event) != want {
			t.Errorf("event %#x: %v", event, !want)
		}
	}
}

func TestSlept(t *testing.T) {
	h := &windowsHost{}
	awake, ok := awakeTime()
	_, all := h.Now()
	if !ok || awake <= 0 || awake > all {
		t.Fatal(ok, awake, all)
	}
	t.Log("this PC runs for", all, "and was awake for", awake, "of it")
	a := h.Slept()
	if b := h.Slept(); a < 0 || b < 0 || b-a >= sleptAtAll || a-b >= sleptAtAll {
		t.Fatal(a, b)
	}
}
