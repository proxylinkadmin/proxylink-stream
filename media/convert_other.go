// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !amd64

package media

const hasAVX2, hasSSSE3 = false, false

func pairAVX2(y0, y1, u, v, s0, s1 *byte, blocks int)  {}
func weaveAVX2(dst, u, v *byte, blocks int)            {}
func pairSSSE3(y0, y1, u, v, s0, s1 *byte, blocks int) {}
func weaveSSE2(dst, u, v *byte, blocks int)            {}
