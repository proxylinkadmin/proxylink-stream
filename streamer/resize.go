// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"fmt"
	"sort"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// MaxResizesPerMinute: a screen that shows more new sizes than this in a minute ends the session,
// so a mode that flaps cannot rebuild encoders or move the input generation on for ever. The end
// is the person's doing (trying resolutions, a rotation that hands out passing sizes), not a
// broken PC: it does not hold this PC off the stream.
const MaxResizesPerMinute = 30

// ResizeSettle: a new size must last this long before an encoder is made for it. Sizes that pass
// within it (a rotation, a mode that is tried and taken back) cost no encoder; the frames of such
// a size are not sent.
const ResizeSettle = 300 * time.Millisecond

// StateAgainAfterResize: the input state is sent once more this long after a size change, in case
// the first note did not reach the page (a full queue on the way drops it, and nothing else would
// make the page ask again).
const StateAgainAfterResize = time.Second

// errTooManyResizes: the session ends, and this PC is not held off for it.
var errTooManyResizes = fmt.Errorf("screen: the screen changed size more than %d times in a minute", MaxResizesPerMinute)

// resizes: when the screen showed a new size in this session (the last minute's only).
type resizes struct{ at []time.Time }

func (r *resizes) add(now time.Time) int {
	cut := now.Add(-time.Minute)
	i := 0
	for i < len(r.at) && !r.at[i].After(cut) {
		i++
	}
	r.at = append(r.at[i:], now)
	return len(r.at)
}

// tellInput: the input loop hears the new picture size at once, before any encoder is made for
// it, so a click aimed at the old picture is refused as stale from here on instead of being
// mapped with the old size onto the new screen. The newest size wins: an older one still waiting
// is replaced.
// fullW, fullH: the screen's size, another one when the picture was made smaller.
func (x *sess) tellInput(w, h, fullW, fullH int) {
	for {
		select {
		case x.resizeCh <- [4]int{w, h, fullW, fullH}:
			return
		default:
		}
		select {
		case <-x.resizeCh:
		default:
		}
	}
}

// resize: the screen changed resolution and the session goes on. A new encoder of the SAME codec
// (the payload type the server and the browser agreed on) at the new size, configured at the rate
// the session uses now, its first frame a key frame; the old one is swapped out under encMu and
// closed. Runs on the capture thread (Media Foundation's objects are made where they are used).
// The input loop was told the size before this (tellInput).
func (x *sess) resize(w, h int) (media.Encoder, error) { return x.remake(w, h, false) }

// remake: resize's work. screen: the encoder is made because the picture is of another screen
// (screens.go), at whatever size; it is not counted as a resize.
func (x *sess) remake(w, h int, screen bool) (media.Encoder, error) {
	cfg := x.a.cfg
	x.encMu.Lock()
	old := x.enc
	x.encMu.Unlock()
	pref := byte(pcctl.CodecVP8)
	if old != nil && old.Codec() == media.H264 {
		pref = pcctl.CodecH264
	}
	x.enter("encoder open (a new picture size or screen)", cfg.EncoderDoing)
	ne, err := cfg.NewEncoder(pref, media.EncoderConfig{W: w, H: h, FPS: cfg.FPS, BitrateBps: int(x.target.Load()) * 9 / 10,
		RefreshPeriod: cfg.RefreshPeriod, KeyMaxBytes: cfg.KeyMaxBytes})
	x.leave()
	if err != nil {
		return nil, fmt.Errorf("screen: the screen changed size to %dx%d and no encoder could be made for it: %w", w, h, err)
	}
	if old != nil && ne.Codec() != old.Codec() {
		x.enter("encoder Close", ne)
		ne.Close()
		x.leave()
		return nil, fmt.Errorf("screen: the screen changed size to %dx%d and the encoder for it is %s, not %s", w, h, ne.Codec(), old.Codec())
	}
	ne.RequestKeyFrame()
	x.encMu.Lock()
	x.enc = ne
	x.encMu.Unlock()
	if old != nil {
		x.enter("encoder Close (the old size's)", old)
		old.Close()
		x.leave()
	}
	if screen {
		x.count(func(s *Stats) { s.W, s.H, s.Encoder = w, h, ne.Name() })
		return ne, nil
	}
	x.count(func(s *Stats) { s.W, s.H, s.Encoder = w, h, ne.Name(); s.Resizes++ })
	x.a.logf("session %x: the screen changed size to %dx%d; the session goes on (encoder %s)", x.start.Session[:4], w, h, ne.Name())
	return ne, nil
}

// ---- the rate, made visible ------------------------------------------------------------------

// RateSummary: min, median and max over the seconds of a session, and the newest, in kbit/s.
type RateSummary struct {
	Min    int `json:"min"`
	Median int `json:"median"`
	Max    int `json:"max"`
	Last   int `json:"last"`
}

// series: samples of one number. Past maxSamples every other sample is dropped and from then on
// only every stride-th is kept, so the median stays one of the whole session's; min and max are exact.
type series struct {
	v        []int
	stride   int
	skip     int
	min, max int
	last     int
	n        int
}

const maxSamples = 3600

func (s *series) add(x int) {
	if s.n == 0 || x < s.min {
		s.min = x
	}
	if s.n == 0 || x > s.max {
		s.max = x
	}
	s.n++
	s.last = x
	if s.stride == 0 {
		s.stride = 1
	}
	if s.skip > 0 {
		s.skip--
		return
	}
	s.skip = s.stride - 1
	s.v = append(s.v, x)
	if len(s.v) >= maxSamples {
		k := s.v[:0]
		for i := 0; i < len(s.v); i += 2 {
			k = append(k, s.v[i])
		}
		s.v = k
		s.stride *= 2
		s.skip = s.stride - 1
	}
}

func (s *series) summary() RateSummary {
	if s.n == 0 {
		return RateSummary{}
	}
	c := append([]int(nil), s.v...)
	sort.Ints(c)
	return RateSummary{Min: s.min, Median: c[len(c)/2], Max: s.max, Last: s.last}
}

// rateTrack: once a second, the server's target and what the encoder made in that second.
type rateTrack struct {
	target, encoded series
	lastBytes       uint64 // the session's count at the last second (it starts at 0)
}

func (r *rateTrack) second(targetBps int, encodedBytes uint64) {
	r.encoded.add(int((encodedBytes - r.lastBytes) * 8 / 1000))
	r.lastBytes = encodedBytes
	r.target.add(targetBps / 1000)
}
