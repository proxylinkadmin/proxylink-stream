// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

func setVector(avx2, ssse3 bool) { hasAVX2, hasSSSE3 = avx2, ssse3 }
