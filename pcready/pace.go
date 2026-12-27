// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
)

// ChangeGap: the least time between two changes of the word on one control connection, except
// the change that takes `ready` back, which is never held.
//
// Why: ingest ends a connection that changes its word more than 6 times in a minute (the
// product's ingest.WordChangesPerMinute; a test on the server's side holds this file against it), and
// counts the age of a `ready` that was taken back and said again from the newest one. A check
// that flaps on this PC (a console session changing hands, a service that answers every other
// time) must cost this PC its offer for a while, never its connection.
//
// The rule this code keeps, in one sentence: ONE CHANGE PER 35 s, A RETRACTION AT ONCE. (The
// server's note of what the streamer owes said "at most one changed word per 10 s"; that is not
// what is built here, on purpose: a `ready` that is taken back never waits, so a `ready` and its
// retraction can fall inside 10 s of each other, and every other change waits 35 s, not 10.)
//
// One exception: the FIRST `ready` of a connection is not held. A new worker connects before its checks
// have run, so its first word is "not known yet"; holding the `ready` that follows a second or two later
// kept every new worker unusable for 35 s, over the page's whole reconnect budget (15 s).
//
// With this gap a connection changes its word at most 2 times in any minute by its own choice
// (first word included) plus one `ready` taken back after each, and once in its life one more: 5 in
// the worst minute, under ingest's 6.
const ChangeGap = 35 * time.Second

// Pacer decides, for ONE control connection, which word a keep-alive carries now. Not safe for
// two goroutines (the keep-alive loop owns it); a new connection gets a new one.
//
//   - The first word of a connection is said as it is.
//   - A word that takes `ready` back is said at once, always.
//   - The first ready word of a connection is said at once.
//   - A ready word that changes in anything else (the count, the mark) before the gap is over is
//     said as NOT ready with the new numbers: never a `ready` beside numbers that are no longer
//     true.
//   - Every other change waits until ChangeGap has passed since the last change; until then the
//     last word is said again. That word is never a `ready` the tracker no longer holds.
type Pacer struct {
	Gap time.Duration // 0 = ChangeGap

	have bool
	was  bool // a ready word was said on this connection
	last pcstatus.Word
	at   time.Time // the last change said
}

// Next: the word to say now, and how long until a held change may be said (0 = nothing is held).
func (p *Pacer) Next(now time.Time, want pcstatus.Word) (say pcstatus.Word, again time.Duration) {
	gap := p.Gap
	if gap <= 0 {
		gap = ChangeGap
	}
	if !p.have {
		p.have, p.was, p.last, p.at = true, want.Ready, want, now
		return want, 0
	}
	if want == p.last {
		return want, 0
	}
	since := now.Sub(p.at)
	if since >= gap || (want.Ready && !p.was) {
		p.was = p.was || want.Ready
		p.last, p.at = want, now
		return want, 0
	}
	if p.last.Ready {
		want.Ready = false // taken back now; said again (if it still holds) after the gap
		p.last, p.at = want, now
		return want, gap
	}
	return p.last, gap - since
}
