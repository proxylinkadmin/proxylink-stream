// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import "time"

// What a guest may read of the PC's clipboard. A member may ask for whatever is on it; a guest gets only
// what is certainly not one of the others' on the picture:
//
//   - after a copy key: the PC itself saw their own Ctrl down with the C or X, the clipboard changed after it,
//     and nobody else did anything between that key and the read (copyMark.acts, opDone.acts);
//   - with the button: only while they are alone, and only what came onto the clipboard since they came in and
//     since the last other person left (clipBase).
//
// Everything else is answered as a copy key that copied nothing: no text, and the clipboard is not read.
// ⚠️ The person sitting at the PC is none of these others: their keys do not pass here.

// clipBase: the clipboard's number that is old for a guest. at: it is taken then, not yet: a program may put
// what somebody copied just before they left there a moment later.
type clipBase struct {
	clip uint32
	at   time.Time
}

// newBase: what is on the clipboard after this wait is old for this person. Only a guest is held to it.
func (s *inSeat) newBase(now time.Time, wait time.Duration) {
	if s.clipSeq == nil || !s.app.Guest() {
		return
	}
	s.base = clipBase{at: now.Add(wait)}
	s.takeBase(now)
}

func (s *inSeat) takeBase(now time.Time) {
	if s.base.at.IsZero() || now.Before(s.base.at) {
		return
	}
	s.base = clipBase{clip: s.clipSeq()}
}

// guestGet: may this get of a guest's be answered with text. proven: what a member's would be (copyChanged).
func (s *inSeat) guestGet(copyKey uint64, proven bool, now time.Time) bool {
	if copyKey != 0 {
		return proven && s.mark.acts == s.app.OthersActs()
	}
	if s.clipSeq == nil || !s.app.Alone() {
		return false
	}
	s.takeBase(now)
	cur := s.clipSeq()
	return s.base.at.IsZero() && s.base.clip != 0 && cur != 0 && cur != s.base.clip
}
