// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadyWaitsAndGivesUp(t *testing.T) {
	var w Wait // nobody ends it
	for _, c := range []struct {
		after, most, want time.Duration
		ok                bool
	}{
		{0, time.Second, 0, true},
		{200 * time.Millisecond, time.Second, 200 * time.Millisecond, true},
		{time.Minute, 300 * time.Millisecond, 300 * time.Millisecond, false},
	} {
		began := time.Now()
		ok, err := w.Ready(func() bool { return time.Since(began) >= c.after }, c.most)
		if d := time.Since(began); err != nil || ok != c.ok || d < c.want || d > c.want+200*time.Millisecond {
			t.Errorf("%+v: %v %v after %v", c, ok, err, d)
		}
	}
}

// What ends a wait ends it at once, and what waited is not sent. letGo ends the wait for a text, not the
// short rest before one.
func TestAWaitEndsAtOnce(t *testing.T) {
	ready := func(says bool) func(w *Wait) error {
		return func(w *Wait) error { _, err := w.Ready(func() bool { return says }, time.Minute); return err }
	}
	for name, c := range map[string]struct {
		run         func(w *Wait) error
		over, letGo bool // which of the two says so
		cut         bool
	}{
		"text, over":   {ready(false), true, false, true},
		"text, letGo":  {ready(false), false, true, true},
		"ready, letGo": {func(w *Wait) error { time.Sleep(200 * time.Millisecond); return ready(true)(w) }, false, true, false},
		"rest, over":   {func(w *Wait) error { return w.Rest(time.Now().Add(time.Minute)) }, true, false, true},
		"rest, letGo":  {func(w *Wait) error { return w.Rest(time.Now().Add(300 * time.Millisecond)) }, false, true, false},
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
	if err := ready(true)(&w); !errors.Is(err, ErrCut) {
		t.Errorf("after a full wait: %v", err)
	}
	if err := w.Rest(time.Time{}); !errors.Is(err, ErrCut) {
		t.Errorf("without a rest: %v", err)
	}
}
