// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package main

import "log"

func probeChild(lg *log.Logger, _ string) int {
	lg.Printf("probe: only on Windows")
	return 2
}
