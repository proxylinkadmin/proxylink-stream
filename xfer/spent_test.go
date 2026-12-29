// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import "testing"

// Files go from one person to another and back: what the first one's session
// spent stays spent.
func TestSpentIDsOutliveAnotherPersonsTurn(t *testing.T) {
	var s SpentIDs
	a, b := [16]byte{1}, [16]byte{2}
	if !s.Take(a, 7) || !s.Take(b, 7) || !s.Take(b, 8) {
		t.Fatal("a first delivery is refused")
	}
	if s.Take(a, 7) || s.Take(b, 7) || !s.Take(a, 8) {
		t.Fatal("a second delivery is taken, or a first one refused, after another session's turn")
	}
	for i := 0; i < 3*SpentSessions; i++ {
		s.Take([16]byte{3, byte(i)}, 1)
	}
	if len(s.sessions) > SpentSessions {
		t.Fatalf("%d sessions are kept", len(s.sessions))
	}
}
