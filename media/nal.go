// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

// H264NALs counts the NAL units of one Annex B access unit:
// total, and of those the coded slices (type 1, non-IDR, and type 5, IDR).
// A frame encoded as one slice has slices == 1; the shape one hardware
// encoder gave in a load test (~15 NAL units a still frame) is the number
// this counter is for.
//
// It looks for the three-byte start code 00 00 01, which also ends every
// four-byte one. Emulation prevention guarantees that 00 00 01 never occurs
// inside a NAL unit, so every match is a unit boundary.
func H264NALs(b []byte) (total, slices int) {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			total++
			switch b[i+3] & 0x1f {
			case 1, 5:
				slices++
			}
			i += 3
		}
	}
	return total, slices
}

// SliceBucket puts a slice count into one of the buckets of a per-session
// histogram: 0 = no slice (or not H.264), 1 = one, 2 = 2-4, 3 = 5-8,
// 4 = 9-16, 5 = more than 16.
func SliceBucket(slices int) int {
	switch {
	case slices <= 0:
		return 0
	case slices == 1:
		return 1
	case slices <= 4:
		return 2
	case slices <= 8:
		return 3
	case slices <= 16:
		return 4
	}
	return 5
}
