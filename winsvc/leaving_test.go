// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"testing"
	"time"
)

func TestLeaving(t *testing.T) {
	var l leaving
	if !l.wait(0) {
		t.Fatal("nothing was started, and it waits")
	}
	for round := 0; round < 2; round++ {
		worker, bar := l.one(), l.one()
		worker()
		if l.wait(20 * time.Millisecond) {
			t.Fatal("the bar is still there")
		}
		time.AfterFunc(50*time.Millisecond, bar)
		if !l.wait(5 * time.Second) {
			t.Fatal("both are gone, and it does not know")
		}
	}
}
