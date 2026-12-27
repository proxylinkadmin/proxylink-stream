// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package doing

import (
	"testing"
	"time"
)

func word(f Func) string { w, _ := f.Doing(); return w }

func TestLogSaysSoWhileTheLineIsWrittenAndNotAfter(t *testing.T) {
	var m Mark
	during := ""
	logf := m.Log(func(string, ...any) { during = word(m.Get) })
	logf("before any call")
	if during != LogWrite || word(m.Get) != "" {
		t.Fatalf("during %q, after %q", during, word(m.Get))
	}
	m.Set("mf Shutdown")
	_, t0 := m.Get()
	time.Sleep(2 * time.Millisecond)
	logf("a teardown step")
	if w, since := m.Get(); during != LogWrite || w != "mf Shutdown" || !since.After(t0) {
		t.Fatalf("during %q, after %q (%s later): what comes next must not pass for a log write", during, w, since.Sub(t0))
	}
	// a word set meanwhile stays
	m.Log(func(string, ...any) { m.Set("mf ProcessInput") })("x")
	if w := word(m.Get); w != "mf ProcessInput" {
		t.Fatal(w)
	}
	if m.Log(nil) != nil || (*Mark)(nil).Log(func(string, ...any) {}) == nil {
		t.Fatal("nil")
	}
}

// Two threads write through one mark: LogWrite never stays behind.
func TestTwoLogWritesLeaveNoLogWord(t *testing.T) {
	var m Mark
	second := m.Log(func(string, ...any) {})
	m.Log(func(string, ...any) { second("inside") })("outside")
	in, out := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() { m.Log(func(string, ...any) { close(in); <-out })("first"); close(done) }()
	<-in
	m.Log(func(string, ...any) { close(out); <-done })("second")
	if w := word(m.Get); w == LogWrite {
		t.Fatal("a finished log write is still the word")
	}
}

func TestLatestIsTheNewestWord(t *testing.T) {
	var a, b Mark
	l := Latest(nil, a.Get, b.Get)
	if word(l) != "" || word(nil) != "" {
		t.Fatal("a word from nothing")
	}
	a.Set("a")
	time.Sleep(time.Millisecond)
	b.Set("b")
	if word(l) != "b" {
		t.Fatal(word(l))
	}
	time.Sleep(time.Millisecond)
	a.Set("a2")
	if word(l) != "a2" {
		t.Fatal(word(l))
	}
}
