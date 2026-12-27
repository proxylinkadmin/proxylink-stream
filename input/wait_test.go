// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// field: a text field that takes one character every pace, up to full.
func field(began time.Time, pace time.Duration, full int) func() (int, bool) {
	return func() (int, bool) { return min(full, int(time.Since(began)/pace)), false }
}

func TestTakenWaitsForTheWholeText(t *testing.T) {
	var w Wait // nobody ends it
	began := time.Now()
	if err := w.Taken(field(began, 10*time.Millisecond, 30), 30); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(began); d < 300*time.Millisecond || d > 600*time.Millisecond {
		t.Errorf("30 characters of 10 ms took %v", d)
	}
}

func TestTakenDoesNotWaitForWhatNeverComes(t *testing.T) {
	var w Wait
	for name, c := range map[string]struct {
		length func() (int, bool)
		want   int
	}{
		"it takes fewer":           {func() (int, bool) { return 5, false }, 9},
		"it does not say":          {func() (int, bool) { return -1, false }, 9},
		"how many is not known":    {func() (int, bool) { return 5, false }, -1},
		"neither says anything":    {func() (int, bool) { return -1, false }, -1},
		"it has them all at first": {func() (int, bool) { return 9, false }, 9},
	} {
		began := time.Now()
		if err := w.Taken(c.length, c.want); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(began); d > takenIdle+300*time.Millisecond {
			t.Errorf("%s: %v", name, d)
		}
	}
}

// A field too busy to answer is still at it: the wait goes on past takenIdle.
func TestABusyFieldIsWaitedFor(t *testing.T) {
	var w Wait
	began := time.Now()
	err := w.Taken(func() (int, bool) {
		if time.Since(began) < takenIdle+300*time.Millisecond {
			return -1, true
		}
		return 9, false
	}, 9)
	if d := time.Since(began); err != nil || d < takenIdle+300*time.Millisecond {
		t.Errorf("%v after %v", err, d)
	}
}

// What ends a wait ends it at once, and what waited is not sent. letGo ends the wait for a text, not the
// short rest before one.
func TestAWaitEndsAtOnce(t *testing.T) {
	never := func() (int, bool) { return int(time.Now().UnixMilli()), false } // always another number
	for name, c := range map[string]struct {
		run         func(w *Wait) error
		over, letGo bool // which of the two says so
		cut         bool
	}{
		"text, over":  {func(w *Wait) error { return w.Taken(never, 9) }, true, false, true},
		"text, letGo": {func(w *Wait) error { return w.Taken(never, 9) }, false, true, true},
		"rest, over":  {func(w *Wait) error { return w.Rest(time.Now().Add(time.Minute)) }, true, false, true},
		"rest, letGo": {func(w *Wait) error { return w.Rest(time.Now().Add(300 * time.Millisecond)) }, false, true, false},
	} {
		var said atomic.Bool
		var w Wait
		w.WaitsUntil(func() bool { return c.over && said.Load() }, func() bool { return c.letGo && said.Load() })
		at := time.Now().Add(150 * time.Millisecond)
		time.AfterFunc(time.Until(at), func() { said.Store(true) })
		err := c.run(&w)
		if errors.Is(err, ErrCut) != c.cut {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(at); c.cut && d > 100*time.Millisecond {
			t.Errorf("%s: %v later", name, d)
		}
	}
	// Also when there is nothing left to wait for: it is asked once more before anything is sent.
	var w Wait
	w.WaitsUntil(func() bool { return true }, nil)
	if err := w.Taken(func() (int, bool) { return 9, false }, 9); !errors.Is(err, ErrCut) {
		t.Errorf("after a full wait: %v", err)
	}
	if err := w.Rest(time.Time{}); !errors.Is(err, ErrCut) {
		t.Errorf("without a rest: %v", err)
	}
}
