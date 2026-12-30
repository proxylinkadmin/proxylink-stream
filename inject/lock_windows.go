// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

import "fmt"

var procLockWorkStation = user32.NewProc("LockWorkStation")

// Lock locks this session, run ONLY by the helper process the service starts with the signed-in user's own token: Windows takes it
// from a process on the user's desktop. nil means that Windows took the request, not that the lock screen stands already. A policy
// that forbids locking (DisableLockWorkstation) makes it fail.
func Lock() error {
	if r, _, err := procLockWorkStation.Call(); r == 0 {
		return fmt.Errorf("LockWorkStation: %w", err)
	}
	return nil
}
