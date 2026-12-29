// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

// sad16x16 is the sum of absolute differences of two 16x16 blocks with the row strides as and bs (0: the
// same row sixteen times). The callers check the bounds (sadAt).
//
//go:noescape
func sad16x16(a *byte, as int, b *byte, bs int) uint32

// sadModes: the sum of absolute differences of a 4x4 block with each of its ten predictions.
//
//go:noescape
func sadModes(src *[16]byte, preds *[nBModes][16]byte, out *[nBModes]int32)
