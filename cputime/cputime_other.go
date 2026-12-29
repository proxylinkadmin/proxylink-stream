// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

// Package cputime says how much processor time this process has used, all its threads together.
package cputime

import (
	"syscall"
	"time"
)

// Used: since the process began, user and kernel. 0: the system did not say.
func Used() time.Duration {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
