// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import "time"

// settling follows the quantiser of the pictures that came out, to say when the last one is as fine as this
// encoder would ever make it: only then may the encoder be left out (Unchanged).
//
// The quantiser alone does not say that. It is the finest from the first second on, so a small change was encoded
// once, was "settled" with that, and nothing touched it again. Microsoft's encoder does not bring every pixel in at
// once: after a long rest 8 pixels were off by up to 43 of 255, where the same encoder given the picture
// again and again had none (measured: the last picture that went in was the last change). So after every
// change the picture goes in touchUps times more. Not at once: what changes all the time (a caret, a clock, Task
// Manager) goes in all the time anyway, and each time is a repeat for the rest of the screen.
type settling struct {
	qp   int   // of the last picture, 0 = none, or the encoder does not say
	flat int   // pictures in a row that were no finer than the one before
	bps  int64 // the rate at which that began

	owed int       // touch-ups the last change still gets
	at   time.Time // when the last picture went in
}

const (
	// flatEnough: the virtual buffer of ownRC drains in 100 ms, 3 pictures; a picture that is still no finer after
	// this many is held by the rate itself.
	flatEnough = 12
	// touchUps, and the time between two of them: longer than a caret stands (530 ms), so a blinking one costs
	// no more than its own pictures.
	touchUps     = 8
	touchUpEvery = 600 * time.Millisecond
)

// finest: the lowest quantiser plan can come to for a picture that does not move, at this rate.
func (r *ownRC) finest(bps int64) int {
	return clampQP(qpFor(r.k*r.riskShare, r.capBytes(bps)), r.qpLo)
}

// made: a picture came out with this quantiser at this rate. same: it was the picture before it once more, and no key frame; at: when
// it went in. Returns settled.
func (s *settling) made(rc *ownRC, qp int, bps int64, same bool, at time.Time) bool {
	if qp <= 0 || s.qp <= 0 || qp != s.qp {
		s.flat, s.bps = 0, bps
	} else {
		s.flat++
	}
	s.qp = qp
	if s.at = at; !same {
		s.owed = touchUps
	} else if s.owed > 0 && s.settled(rc, bps) { // a repeat that is still coarse makes the picture finer: it is not one of them
		s.owed--
	}
	return s.settled(rc, bps)
}

func (s *settling) settled(rc *ownRC, bps int64) bool {
	if rc == nil || s.qp <= 0 {
		return false // Windows' own rate control: nothing is known of what it would do
	}
	return s.qp <= rc.finest(bps) || s.flat >= flatEnough && bps <= s.bps+s.bps/10
}

// touchUp: the settled picture goes through the encoder once more now.
func (s *settling) touchUp(at time.Time) bool { return s.owed > 0 && at.Sub(s.at) >= touchUpEvery }
