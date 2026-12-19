// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import "testing"

func au(types ...byte) []byte {
	var b []byte
	for i, t := range types {
		if i%2 == 0 {
			b = append(b, 0, 0, 0, 1) // four-byte start code
		} else {
			b = append(b, 0, 0, 1)
		}
		b = append(b, 0x60|t, 0x88, 0x84, 0x21, 0x10)
	}
	return b
}

func TestH264NALs(t *testing.T) {
	for _, c := range []struct {
		name          string
		b             []byte
		total, slices int
	}{
		{"empty", nil, 0, 0},
		{"key frame, one slice", au(7, 8, 5), 3, 1},
		{"P frame, one slice", au(1), 1, 1},
		{"P frame, 15 slices", au(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1), 15, 15},
		{"key, SEI, 4 IDR slices", au(7, 8, 6, 5, 5, 5, 5), 7, 4},
		{"not Annex B", []byte{0x41, 1, 2, 3, 4}, 0, 0},
	} {
		tot, sl := H264NALs(c.b)
		if tot != c.total || sl != c.slices {
			t.Errorf("%s: got %d units, %d slices; want %d, %d", c.name, tot, sl, c.total, c.slices)
		}
	}
}

func TestSliceBucket(t *testing.T) {
	want := map[int]int{0: 0, 1: 1, 2: 2, 4: 2, 5: 3, 8: 3, 9: 4, 15: 4, 16: 4, 17: 5, 68: 5}
	for n, b := range want {
		if got := SliceBucket(n); got != b {
			t.Errorf("SliceBucket(%d) = %d, want %d", n, got, b)
		}
	}
}
