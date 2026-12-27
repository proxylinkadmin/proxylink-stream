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
// waits. Both are asked about every waitLook and once more before anything is sent.
type Waiter interface{ WaitsUntil(over, letGo func() bool) }

// Wait is the waiting of such an injector.
type Wait struct{ over, letGo func() bool }

func (w *Wait) WaitsUntil(over, letGo func() bool) { w.over, w.letGo = over, letGo }

const (
	waitLook = 20 * time.Millisecond
	// takenIdle: no new character for so long, and the field has all it will take. takenMost: the longest wait.
	takenIdle = 700 * time.Millisecond
	takenMost = 5 * time.Second
)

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

// Taken waits until a text field holds want units (want < 0: how many is not known), until it takes no
// more, or for takenMost. length: how many it holds now, n < 0 when it does not say; busy: it did not
// answer in time. ErrCut: over or letGo said so.
func (w *Wait) Taken(length func() (n int, busy bool), want int) error {
	began := time.Now()
	n, _ := length()
	for since := began; (want < 0 || n != want) && time.Since(since) < takenIdle && time.Since(began) < takenMost; {
		if yes(w.letGo) {
			return ErrCut
		}
		if err := w.Rest(time.Now().Add(waitLook)); err != nil {
			return err
		}
		if now, busy := length(); busy || now >= 0 && now != n {
			since = time.Now()
			if !busy {
				n = now
			}
		}
	}
	if yes(w.over) || yes(w.letGo) {
		return ErrCut
	}
	return nil
}
