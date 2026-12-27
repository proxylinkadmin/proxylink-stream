// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"encoding/binary"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Desktop Duplication can hand out a picture that is black everywhere while the screen is not:
//
//   - the first frame of a new duplication, when nothing has been presented yet. The real picture follows
//     as soon as something is: after 30 to 180 ms on a test PC (Windows 11, Microsoft Basic Render Driver;
//     the frame says so with LastPresentTime 0 and AccumulatedFrames 0);
//   - for as long as the display is off. Nothing follows, and GDI has the real picture all the while;
//   - for ever, with some drivers.
//
// With the display off it was also seen to give no first frame at all, which is judged the same: a new
// duplication owes a picture at once.
//
// A screen can also really be black. So a black picture is not believed at once: GDI is asked, and what GDI
// says decides.

const (
	// blackWait: how long only black must have come before GDI is asked.
	blackWait = 500 * time.Millisecond
	// blackAgain: how long GDI's "it is really black" is believed.
	blackAgain = 5 * time.Second
	// After Desktop Duplication was left for being black, each try to go back to it that shows black again
	// doubles the time to the next one, up to this: a try holds the picture up for blackWait.
	dxgiRetryMax = 5 * time.Minute
)

type blackAct int

const (
	blackPass blackAct = iota // hand out what there is
	blackHold                 // hand out nothing: only black or nothing came, and nothing was handed out before it
	blackAsk                  // ask GDI, and then tell agreed or leave the path
)

// blackWatch judges the pictures of one built duplication. A new one for every build.
type blackWatch struct {
	shown  bool      // a picture of this build was handed out
	since  time.Time // since when only black, or nothing at all, came; zero: the last picture was not black
	agreed time.Time // when GDI last said that the screen is really black
}

// picture: one came.
func (b *blackWatch) picture(now time.Time, black bool) blackAct {
	if !black {
		*b = blackWatch{shown: true}
		return blackPass
	}
	if b.since.IsZero() {
		b.since = now
	}
	return b.due(now)
}

// nothing: no picture came. A black one may still be the last that did, or none has come yet.
func (b *blackWatch) nothing(now time.Time) blackAct {
	if b.since.IsZero() {
		if b.shown {
			return blackPass
		}
		b.since = now
	}
	return b.due(now)
}

func (b *blackWatch) due(now time.Time) blackAct {
	switch {
	case !b.agreed.IsZero() && now.Sub(b.agreed) < blackAgain:
		return blackPass
	case b.agreed.IsZero() && now.Sub(b.since) < blackWait:
		if b.shown {
			return blackPass // the viewer sees at once that the screen went black, true or not
		}
		return blackHold
	}
	return blackAsk
}

// isAgreed: GDI has nothing but black either, or cannot be asked. owed: no picture of this build was handed
// out yet, so the black one must be now.
func (b *blackWatch) isAgreed(now time.Time) (owed bool) {
	owed = !b.shown
	b.agreed, b.shown = now, true
	return owed
}

// retryAfterBlack: the next pause between two tries to go back to Desktop Duplication.
func retryAfterBlack(last time.Duration) time.Duration {
	return min(max(2*last, dxgiRetryEvery), dxgiRetryMax)
}

const dxgiRetryEvery = 10 * time.Second

// allBlack: every pixel is 0,0,0, whatever its fourth byte. It stops at the first that is not, so only a
// picture that is black costs a whole look.
func allBlack(p *media.BGRA) bool {
	const colours = 0x00FFFFFF00FFFFFF
	for y := 0; y < p.H; y++ {
		row := p.Pix[y*p.Stride : y*p.Stride+p.W*4]
		for ; len(row) >= 8; row = row[8:] {
			if binary.LittleEndian.Uint64(row)&colours != 0 {
				return false
			}
		}
		if len(row) == 4 && binary.LittleEndian.Uint32(row)&0x00FFFFFF != 0 {
			return false
		}
	}
	return true
}
