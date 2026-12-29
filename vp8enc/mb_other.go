// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !amd64

package vp8enc

var fastMB = false

func fwdMB(src *byte, ss int, pred *byte, ps int, coef *int16, rows int) { panic("no") }
func quantMB(coef *int16, n int, q *quantVec, lev, dq *int16, eob *byte) { panic("no") }
func invMB(dq *int16, pred *byte, ps int, dst *byte, ds int, rows int)   { panic("no") }
func tap6(dst *byte, ds int, src *byte, ss int, step int, h int)         { panic("no") }
func sad16(a *byte, as int, b *byte, bs int) uint32                      { panic("no") }
func sad8x2(a *byte, b *byte, stride int) uint32                         { panic("no") }
func y2fwd(coef *int16, out *int16)                                      { panic("no") }
func y2inv(in *int16, dq *int16)                                         { panic("no") }
