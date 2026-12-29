// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"time"
)

// ErrCut: the injector was waiting, and what it waited to send was not to be sent any more. Nothing was sent.
var ErrCut = errors.New("input: let go while it waited; nothing was sent")

// Waiter: an injector that sometimes has to wait before it sends (package inject: Windows 11's Notepad).
// It waits on the caller's one goroutine, so whatever must not wait has to end the wait. over: the session
// is ending, or nothing may be applied now. letGo: the page's own release stands behind the message that
// waits. Both are asked about every waitLook, over also once more before anything is sent.
type Waiter interface{ WaitsUntil(over, letGo func() bool) }

// Wait is the waiting of such an injector.
type Wait struct{ over, letGo func() bool }

func (w *Wait) WaitsUntil(over, letGo func() bool) { w.over, w.letGo = over, letGo }

const waitLook = 20 * time.Millisecond

func yes(f func() bool) bool { return f != nil && f() }

// Rest waits until the time t. ErrCut: over said so.
func (w *Wait) Rest(t time.Time) error {
	for {
		if yes(w.over) {
			return ErrCut
		}
		d := time.Until(t)
		if d <= 0 {
			return nil
		}
		time.Sleep(min(d, waitLook))
	}
}

// Ready waits until ready says yes, at most for most: false when it never did. ErrCut: over said so, or letGo
// while ready still said no. What is ready goes out: a release that is already queued stands BEHIND it.
func (w *Wait) Ready(ready func() bool, most time.Duration) (bool, error) {
	for end := time.Now().Add(most); ; {
		ok := ready()
		if yes(w.over) || !ok && yes(w.letGo) {
			return false, ErrCut
		}
		if ok || !time.Now().Before(end) {
			return ok, nil
		}
		time.Sleep(waitLook)
	}
}
