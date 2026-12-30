// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"slices"
	"time"
)

// After a crash or a kill nothing of ours runs, so nothing can take a paste off the PC (or show a screen) until the service
// is there again: Windows starts it again by itself. Only when the process ended without a word: a
// stop, an update, and a service that gives up on purpose (exitQuickEnds) all report "stopped" first, and stay so.
var recoverAfter = []time.Duration{time.Minute, time.Minute, 10 * time.Minute} // the last one for every crash after it

const recoverReset = 24 * 60 * 60 // seconds without a crash, and it counts from the first again

// recoverable is a service of Windows, or a test.
type recoverable interface {
	Restarts() (after []time.Duration, reset uint32, onStops bool, err error)
	SetRestarts(after []time.Duration, reset uint32) error
	SetRecoveryActionsOnNonCrashFailures(bool) error
}

// setRecovery writes only what is not so already.
func setRecovery(s recoverable) error {
	after, reset, onStops, err := s.Restarts()
	if err != nil || reset != recoverReset || !slices.Equal(after, recoverAfter) {
		if err := s.SetRestarts(recoverAfter, recoverReset); err != nil {
			return err
		}
	}
	if err != nil || onStops {
		return s.SetRecoveryActionsOnNonCrashFailures(false)
	}
	return nil
}
