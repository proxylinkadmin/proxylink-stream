// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import "golang.org/x/sys/cpu"

// The macroblock's arithmetic, sixteen numbers at a time. Each gives exactly what the Go code of codeMB gives.
var fastMB = cpu.X86.HasAVX2

// fwdMB: residual and forward DCT of rows times four 4x4 blocks side by side; coef gets sixteen numbers a block.
//
//go:noescape
func fwdMB(src *byte, ss int, pred *byte, ps int, coef *int16, rows int)

// quantMB quantises n blocks: levels in scan order, the dequantised coefficients, and the scan position after
// the last level that is not 0.
//
//go:noescape
func quantMB(coef *int16, n int, q *quantVec, lev, dq *int16, eob *byte)

// invMB: the inverse DCT of rows times four blocks, added to pred.
//
//go:noescape
func invMB(dq *int16, pred *byte, ps int, dst *byte, ds int, rows int)

// tap6: h lines of eight pixels, each the mean of the six around it that lie step apart (3 -16 77 77 -16 3);
// src is the first of the six.
//
//go:noescape
func tap6(dst *byte, ds int, src *byte, ss int, step int, h int)

// sad16 is sad16x16 with AVX2.
//
//go:noescape
func sad16(a *byte, as int, b *byte, bs int) uint32

// sad8x2 is the sum of absolute differences of two 8x8 blocks of the same stride.
//
//go:noescape
func sad8x2(a *byte, b *byte, stride int) uint32

// y2fwd is fwht4 on the DC coefficients of the sixteen blocks of coef; y2inv is iwht4, the results at the DC
// places of dq.
//
//go:noescape
func y2fwd(coef *int16, out *int16)

//go:noescape
func y2inv(in *int16, dq *int16)
