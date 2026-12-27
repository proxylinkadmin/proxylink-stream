// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import "time"

// A picture that does not change.
//
// The capture loop encodes the last picture again whenever the screen gave no new one. That is needed:
// the first encoding of a change is coarse and each repeat makes it finer, a packet lost at the end of a
// change is only missed when another one follows, and the page and the server take 5 seconds without a
// frame for a broken line. But at every turn of the loop it costs as much as a new picture, and on a PC
// whose encoder is the limit the next change waits for it (measured on test PCs: 35 to 37 of 100
// encoded pictures had not changed, 55 ms each).
//
// With Config.StillFPS the repeats are paced: stillSharp of them stillQuick apart, then StillFPS a second.
// Only for the software H.264 encoder: a hardware one costs the processor little and may hold
// a picture back until the next one comes, and the built-in VP8 spreads its refresh over repeats.

const (
	softwareH264 = "mf-h264-sw" // media.Encoder.Name of Windows' software encoder
	// stillSharp: the rate control lowers the quantiser by at most 4 a frame (mfh264/ownrc.go), so from
	// the coarsest picture (51) to its finest (18) it takes 9.
	stillSharp = 9
	stillQuick = 100 * time.Millisecond
)

// stillEvery: the gap between repeats of a sharp picture; 0 = not paced. Never over a second.
func stillEvery(fps int) time.Duration {
	if fps <= 0 {
		return 0
	}
	return time.Second / time.Duration(fps)
}

type still struct {
	every time.Duration
	owed  bool      // a new picture, or a new encoder, and nothing of it came out of the encoder yet
	n     int       // repeats since
	at    time.Time // when the last picture that came out went in
}

// owe: the picture in hand must be encoded, whatever the pace.
func (s *still) owe() { s.owed = true }

// skip: the picture in hand came out of the encoder before, and its next repeat is not due.
func (s *still) skip(now time.Time) bool {
	if s.owed {
		return false
	}
	gap := s.every
	if s.n < stillSharp {
		gap = min(gap, stillQuick)
	}
	return now.Sub(s.at) < gap
}

// sent: the encoder gave a frame for the picture that went in at t.
func (s *still) sent(t time.Time) {
	if s.owed {
		s.owed, s.n = false, 0
	} else {
		s.n++
	}
	s.at = t
}
