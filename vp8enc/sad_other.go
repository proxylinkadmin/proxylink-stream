// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !amd64

package vp8enc

import "unsafe"

func sad16x16(a *byte, as int, b *byte, bs int) uint32 {
	return sad16x16Go(unsafe.Slice(a, 15*as+16), as, unsafe.Slice(b, 15*bs+16), bs)
}

func sadModes(src *[16]byte, preds *[nBModes][16]byte, out *[nBModes]int32) {
	sadModesGo(src, preds, out)
}
