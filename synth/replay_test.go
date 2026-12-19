// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package synth

import (
	"bytes"
	"testing"
)

func TestSplitAccessUnits(t *testing.T) {
	sps := []byte{0, 0, 0, 1, 0x67, 1, 2}
	pps := []byte{0, 0, 0, 1, 0x68, 3}
	// IDR in two slices (first_mb 0, then not 0), then two P frames of one
	// slice each, the second with a three-byte start code.
	idrA := []byte{0, 0, 0, 1, 0x65, 0x88, 9}
	idrB := []byte{0, 0, 0, 1, 0x65, 0x40, 9}
	p1 := []byte{0, 0, 0, 1, 0x41, 0x9a, 7}
	p2 := []byte{0, 0, 1, 0x41, 0x9a, 8}
	s := bytes.Join([][]byte{sps, pps, idrA, idrB, p1, p2}, nil)
	aus := SplitAccessUnits(s)
	if len(aus) != 3 {
		t.Fatalf("%d access units, want 3", len(aus))
	}
	if !hasIDR(aus[0]) || hasIDR(aus[1]) {
		t.Fatal("IDR in the wrong unit")
	}
	if BodyCRC(p2) != BodyCRC(aus[2]) {
		t.Fatal("a three-byte start code changed the body key")
	}
	if BodyCRC(aus[0]) != BodyCRC(bytes.Join([][]byte{sps, pps, idrA, idrB}, nil)) {
		t.Fatal("the key frame's key differs")
	}
}
