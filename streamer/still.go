// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// A picture that does not change.
//
// The capture loop encodes the last picture again whenever the screen gave no new one. That is needed until the
// picture is as sharp as it gets: the first encoding of a change is coarse and each repeat makes it finer.
// After that the repeats serve only the line: a packet lost at the end of a change is missed when another one
// follows, the server reads the line's rate from the packets, and the page and the server take 5 seconds
// without a frame for a broken line. Windows' software encoder takes nearly as long for a repeat as for a new
// picture, and that was the whole cost of a still screen.
//
// With Config.StillFPS the repeats go on at every turn, as without it, until the encoder says that the picture
// is settled (media.EncodedFrame.Settled), and then StillFPS a second; and these are not encoded at all when
// the encoder can say "nothing changed" by itself (unchanger). Only for the software H.264 encoder: a hardware
// one costs the processor little and may hold a picture back until the next one comes, and the built-in VP8
// spreads its refresh over repeats.

// softwareH264: media.Encoder.Name of Windows' software encoder.
const softwareH264 = "mf-h264-sw"

// unchanger: an encoder that can make a picture that repeats the last one, without encoding. nil when it
// cannot now, or when it would make the picture finer if it were given again: then it is encoded.
type unchanger interface {
	Unchanged(at time.Time) *media.EncodedFrame
}

// stillEvery: the gap between repeats of a settled picture; 0 = not paced. Never over a second.
func stillEvery(fps int) time.Duration {
	if fps <= 0 {
		return 0
	}
	return time.Second / time.Duration(fps)
}

type still struct {
	every   time.Duration
	turn    time.Duration // the loop's own pace: a repeat is due at the turn nearest to every
	owed    bool          // a new picture, or a new encoder, and nothing of it came out of the encoder yet
	settled bool          // the picture is as fine as it gets
	at      time.Time     // when the last picture that came out went in
}

// owe: the picture in hand must be encoded, whatever the pace.
func (s *still) owe() { s.owed = true }

// calm: there is nothing to do for the picture in hand but to repeat it now and then.
func (s *still) calm() bool { return s.every > 0 && s.settled && !s.owed }

// skip: calm, and the next repeat is not due.
func (s *still) skip(now time.Time) bool { return s.calm() && now.Sub(s.at) < s.every-s.turn/2 }

// sent: a frame came out for the picture that went in at t.
func (s *still) sent(t time.Time, settled bool) { s.owed, s.settled, s.at = false, settled, t }
