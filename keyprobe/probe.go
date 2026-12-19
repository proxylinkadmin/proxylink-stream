// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package keyprobe: the PC half of the key log's password rule (a key typed
// into a PASSWORD field is stored as a dot). Before the worker injects a key
// or a text message it asks what the focused element is; the answer rides in the two high bits of
// that message's ack (package keyfield). Nothing here ever sees, stores or sends a character or the
// field's text: the answer is one of three words.
//
// Probe bounds the question in time: the worker's input loop waits at most Limit (20 ms) and then
// injects with NO bit (keyfield.NotKnown). A read that is still running when the next key comes is
// not waited for again: that key gets no bit at once. Unknown is never "not a password".
//
// Tracker keeps the field of each key's DOWN, so its up, repeat and the PC's own held_30s release
// say the stricter of their own field and the down's (the up of the last
// password character comes after Enter or Tab moved the focus). Ingest enforces the same rule
// itself; the PC is consistent with it so that no ack ever says less than the down did.
package keyprobe

import (
	"runtime"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
)

// Limit: how long the input loop waits for an answer (keylog-rules-report, PC requirement 2).
const Limit = 20 * time.Millisecond

// Reader: one look at the focused element, on the probe's own OS thread. It returns NotKnown on
// anything it is not sure of.
type Reader func() keyfield.Field

// Start runs ON the probe's OS thread before the first read (COM, UI Automation). It returns the
// reader and what to run when the probe closes. An error: every answer is NotKnown.
type Start func() (Reader, func(), error)

type Counters struct {
	Asked    atomic.Uint64
	Clear    atomic.Uint64
	Password atomic.Uint64
	Unsure   atomic.Uint64 // the reader answered NotKnown
	TimedOut atomic.Uint64 // no answer within the limit
	Busy     atomic.Uint64 // an earlier read was still running: not asked
}

// Probe asks Reader one question at a time, on one OS thread it never leaves.
type Probe struct {
	limit time.Duration
	req   chan chan keyfield.Field
	done  chan struct{}
	C     Counters
}

// New starts the probe's goroutine (locked to its OS thread for life). limit <= 0 = Limit.
func New(start Start, limit time.Duration) *Probe {
	if limit <= 0 {
		limit = Limit
	}
	p := &Probe{limit: limit, req: make(chan chan keyfield.Field), done: make(chan struct{})}
	go func() {
		runtime.LockOSThread() // COM's apartment and the thread's desktop belong to this thread
		read, stop, err := start()
		if stop != nil {
			defer stop()
		}
		for {
			select {
			case <-p.done:
				return
			case reply := <-p.req:
				f := keyfield.NotKnown
				if err == nil && read != nil {
					f = safeRead(read)
				}
				reply <- f // buffered: a reply nobody waits for any more is dropped with its channel
			}
		}
	}()
	return p
}

func safeRead(read Reader) (f keyfield.Field) {
	defer func() {
		if recover() != nil {
			f = keyfield.NotKnown
		}
	}()
	return read()
}

// Close ends the probe's goroutine after the read it may be in.
func (p *Probe) Close() {
	if p != nil {
		select {
		case <-p.done:
		default:
			close(p.done)
		}
	}
}

// Field: the focused element's field now, or NotKnown when the answer did not come within the
// limit, the probe is still in an earlier read, or the probe is nil. Never blocks beyond the limit.
func (p *Probe) Field() keyfield.Field {
	if p == nil {
		return keyfield.NotKnown
	}
	p.C.Asked.Add(1)
	reply := make(chan keyfield.Field, 1)
	select {
	case p.req <- reply: // the goroutine was idle and took it
	default:
		p.C.Busy.Add(1)
		return keyfield.NotKnown
	}
	t := time.NewTimer(p.limit)
	defer t.Stop()
	select {
	case f := <-reply:
		switch f {
		case keyfield.Clear:
			p.C.Clear.Add(1)
		case keyfield.Secret:
			p.C.Password.Add(1)
		default:
			p.C.Unsure.Add(1)
			f = keyfield.NotKnown
		}
		return f
	case <-t.C:
		p.C.TimedOut.Add(1)
		return keyfield.NotKnown
	}
}

// Tracker: the field of each key the session pressed and has not let go of. Used on the input
// loop's goroutine only.
type Tracker struct {
	m map[input.Key]keyfield.Field
}

// Key: the field to report for a key message whose own look said f. A down (or a repeat, which is a
// down) remembers the stricter of f and what an earlier down of the same press said; an up reports
// the stricter of f and its down's field (no down seen: NotKnown) and forgets the key.
func (t *Tracker) Key(k input.Key, down bool, f keyfield.Field) keyfield.Field {
	if t.m == nil {
		t.m = map[input.Key]keyfield.Field{}
	}
	was, seen := t.m[k]
	if down {
		if seen {
			f = keyfield.Stricter(f, was)
		}
		t.m[k] = f
		return f
	}
	delete(t.m, k)
	if !seen {
		was = keyfield.NotKnown
	}
	return keyfield.Stricter(f, was)
}

// Released: the PC let go of k by itself (held_30s): the field of its down, NotKnown when none was
// seen. Forgets the key.
func (t *Tracker) Released(k input.Key) keyfield.Field {
	was, seen := t.m[k]
	delete(t.m, k)
	if !seen {
		return keyfield.NotKnown
	}
	return was
}

// ReleasedAll: everything was let go (the page's release, a desktop change, expiry, the end).
func (t *Tracker) ReleasedAll() { clear(t.m) }

// Held: keys remembered (tests).
func (t *Tracker) Held() int { return len(t.m) }
