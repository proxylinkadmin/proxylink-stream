// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import "encoding/binary"

// sadAt: the 16x16 blocks at a[ao] and b[bo], both wholly inside.
func sadAt(a []byte, ao, as int, b []byte, bo, bs int) uint32 {
	_, _ = a[ao+15*as+15], b[bo+15*bs+15]
	if fastMB {
		return sad16(&a[ao], as, &b[bo], bs)
	}
	return sad16x16(&a[ao], as, &b[bo], bs)
}

// sad16x16Go is what sad16x16 must give.
func sad16x16Go(a []byte, as int, b []byte, bs int) uint32 {
	var s uint32
	for j := 0; j < 16; j++ {
		s += sad(a[j*as:j*as+16], b[j*bs:])
	}
	return s
}

func equal8x8(a []byte, ao, as int, b []byte, bo, bs int) bool {
	for j := 0; j < 8; j++ {
		if binary.LittleEndian.Uint64(a[ao+j*as:]) != binary.LittleEndian.Uint64(b[bo+j*bs:]) {
			return false
		}
	}
	return true
}

func copy16x16(d []byte, do, ds int, s []byte, so, ss int) {
	for j := 0; j < 16; j++ {
		*(*[16]byte)(d[do+j*ds:]) = *(*[16]byte)(s[so+j*ss:])
	}
}

func copy8x8(d []byte, do, ds int, s []byte, so, ss int) {
	for j := 0; j < 8; j++ {
		*(*[8]byte)(d[do+j*ds:]) = *(*[8]byte)(s[so+j*ss:])
	}
}

func fill16(p *[16]byte, v byte) {
	for i := range p {
		p[i] = v
	}
}

// sadModesGo is what sadModes must give.
func sadModesGo(src *[16]byte, preds *[nBModes][16]byte, out *[nBModes]int32) {
	for m := range preds {
		out[m] = int32(sad(src[:], preds[m][:]))
	}
}
