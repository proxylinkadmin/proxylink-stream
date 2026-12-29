// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package cputime says how much processor time this process has used, all its threads together.
package cputime

import (
	"time"

	"golang.org/x/sys/windows"
)

// Used: since the process began, user and kernel. 0: Windows did not say.
func Used() time.Duration {
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exit, &kernel, &user) != nil {
		return 0
	}
	ticks := func(t windows.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) } // of 100 ns
	return time.Duration(ticks(kernel)+ticks(user)) * 100
}
