// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import "golang.org/x/sys/cpu"

// hasAVX2: the processor and Windows both know the 256-bit registers (Intel servers since 2013; a VM can be
// told to hide them). hasSSSE3: the 128-bit way, every processor that runs Windows 10 as we know them.
var hasAVX2, hasSSSE3 = cpu.X86.HasAVX2, cpu.X86.HasSSSE3

// pairAVX2 converts 32*blocks pixels of two picture rows. The bytes are pairGo's.
//
//go:noescape
func pairAVX2(y0, y1, u, v, s0, s1 *byte, blocks int)

// weaveAVX2 writes 32*blocks pairs u, v.
//
//go:noescape
func weaveAVX2(dst, u, v *byte, blocks int)

// pairSSSE3 and weaveSSE2: the same, 16 pixels, or pairs, a block.
//
//go:noescape
func pairSSSE3(y0, y1, u, v, s0, s1 *byte, blocks int)

//go:noescape
func weaveSSE2(dst, u, v *byte, blocks int)
