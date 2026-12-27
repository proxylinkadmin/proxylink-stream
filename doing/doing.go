// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package doing holds one word: which outside call a thread is in now, and since when. The thread
// sets it right before each call into Windows (a graphics or encoder driver may never return from
// one); the session's watchdog (package streamer) reads it to name the call and to tell "one call
// that does not return" from "slow, but moving on". Reading takes no lock and never touches the
// thread that may be stuck.
package doing

import (
	"sync/atomic"
	"time"
)

type op struct {
	what  string
	since time.Time
}

// Mark is ready to use as its zero value. A nil *Mark takes and gives nothing.
type Mark struct{ p atomic.Pointer[op] }

// Set: the thread is about to make this call. It stands until the next Set: a word left over from
// an earlier piece of work is told by its time.
func (m *Mark) Set(what string) {
	if m != nil {
		m.p.Store(&op{what, time.Now()})
	}
}

// Get: the last word set and when, or "" when none was.
func (m *Mark) Get() (what string, since time.Time) {
	if m == nil {
		return "", time.Time{}
	}
	if o := m.p.Load(); o != nil {
		return o.what, o.since
	}
	return "", time.Time{}
}

// LogWrite is the word of a thread that writes a line to the log. The watchdog never judges it as a
// call: a disk that blocks is not a driver that hangs.
const LogWrite = "writing a line to the log"

// Log: logf for the thread that owns this mark. The word is LogWrite while the line is written and the
// one from before it (its time new) after, so that what the thread does next is not taken for a log
// write. nil gives nil.
func (m *Mark) Log(logf func(string, ...any)) func(string, ...any) {
	if m == nil || logf == nil {
		return logf
	}
	return func(f string, a ...any) {
		before, mine := m.p.Load(), &op{LogWrite, time.Now()}
		m.p.Store(mine)
		logf(f, a...)
		var after *op
		if before != nil && before.what != LogWrite {
			after = &op{before.what, time.Now()}
		}
		m.p.CompareAndSwap(mine, after) // not when another thread has set a word since
	}
}

// Func is a word asked for by a function, for work that has no object yet: a source or an encoder that
// is still being opened. nil says nothing.
type Func func() (what string, since time.Time)

// Doing: a Func is a Doer.
func (f Func) Doing() (string, time.Time) {
	if f == nil {
		return "", time.Time{}
	}
	return f()
}

// Latest: the newest word of these.
func Latest(of ...Func) Func {
	return func() (what string, since time.Time) {
		for _, f := range of {
			if w, t := f.Doing(); w != "" && (what == "" || t.After(since)) {
				what, since = w, t
			}
		}
		return what, since
	}
}

// Doer is a source or an encoder that can say it. It must answer at once, whatever its thread does.
type Doer interface {
	Doing() (what string, since time.Time)
}

// Of: d's own word, "" when it has none to give.
func Of(d any) (what string, since time.Time) {
	if x, ok := d.(Doer); ok && x != nil {
		return x.Doing()
	}
	return "", time.Time{}
}
