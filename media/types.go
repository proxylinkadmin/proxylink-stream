// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package media holds the few types every part of the streamer shares: a
// captured picture, an encoded frame, and the two interfaces (Capturer,
// Encoder) behind which the Windows-only code and the codecs sit.
//
// Nothing in this package talks to the network or to Windows.
package media

import "time"

// Codec names what an Encoder produces. The values are the RTP codec names.
type Codec string

const (
	H264 Codec = "H264"
	VP8  Codec = "VP8"
)

// H264Fmtp is what both ends announce to the browser for H.264 (the PC in
// its hello, the relay in its offer). It lives here, not in the streamer, so
// that the PC binary needs no WebRTC package for one string.
const H264Fmtp = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"

// BGRA is one captured picture as Windows hands it over: 4 bytes a pixel,
// blue first, rows top to bottom, Stride bytes a row (Stride >= 4*W).
type BGRA struct {
	W, H     int
	Stride   int
	Pix      []byte
	Captured time.Time
	// Seq names this picture among all of its process, 0 = no name. Base != 0: outside of Changed it is the
	// same, to the byte, as the picture named Base. Base 0: nothing is known, all of it may have changed.
	Seq, Base uint64
	Changed   []Rect // valid as long as Pix
	// Entire: every pixel of Pix is as the screen shows it, also where Changed names nothing. Not so when Pix is
	// a copy of our own in which only Changed was brought up to date.
	Entire bool
}

// Frame is one picture in I420 (planar YUV 4:2:0, BT.601 limited range).
// W and H are even. The capturer's owner converts BGRA to this once; every
// encoder takes this.
type Frame struct {
	W, H             int
	Y, U, V          []byte
	StrideY, StrideC int
	Captured         time.Time
	// Same: the screen gave nothing new, this is the picture the encoder had last, once more.
	Same bool
	// FullW, FullH: the size of the screen this picture was made smaller from (package screen's
	// limit), 0 when it was not. A click on the picture is mapped to the screen with them.
	FullW, FullH int
}

// Full: the size of the screen the picture shows: its own unless it was made smaller.
func (f *Frame) Full() (w, h int) {
	if f.FullW > 0 && f.FullH > 0 {
		return f.FullW, f.FullH
	}
	return f.W, f.H
}

// NewFrame allocates a black frame. Odd sizes are rounded down.
func NewFrame(w, h int) *Frame {
	w &^= 1
	h &^= 1
	f := &Frame{W: w, H: h, StrideY: w, StrideC: w / 2}
	f.Y = make([]byte, w*h)
	f.U = make([]byte, (w/2)*(h/2))
	f.V = make([]byte, (w/2)*(h/2))
	for i := range f.Y {
		f.Y[i] = 16
	}
	for i := range f.U {
		f.U[i] = 128
		f.V[i] = 128
	}
	return f
}

// EncodedFrame is one access unit.
//
//	H264: Annex B (start codes), SPS and PPS in front of every IDR.
//	VP8:  one frame as RFC 6386 defines it.
type EncodedFrame struct {
	Codec    Codec
	Data     []byte
	Key      bool // decodable with nothing before it (IDR / VP8 key frame)
	Repair   bool // VP8: not a key frame, but it needs only a picture the viewers have had for a while (vp8enc/golden.go)
	Settled  bool // the same picture given again would not come out finer, at the rate the encoder has now
	Captured time.Time
}

// EncoderConfig is what the session asks of any encoder.
type EncoderConfig struct {
	W, H       int
	FPS        int
	BitrateBps int
	// RefreshPeriod: when > 0 the encoder renews the whole picture with intra
	// blocks spread over this many frames, again and again, instead of ever
	// sending a periodic key frame. 0 = no periodic refresh of any kind.
	RefreshPeriod int
	// KeyMaxBytes: the largest key frame the encoder may produce when one is
	// unavoidable (the first frame, a PLI). It lowers quality to fit. 0 = no cap.
	KeyMaxBytes int
}

// Encoder is the one interface in front of Media Foundation H.264 and the
// in-binary VP8. An Encoder is used from one goroutine, except SetBitrate and
// RequestKeyFrame, which may be called from any.
type Encoder interface {
	Codec() Codec
	// Name says which implementation this is, for the counters:
	// "mf-h264-hw", "mf-h264-sw", "vp8-go".
	Name() string
	// Encode returns nil, nil when the encoder chose to send nothing for this
	// picture. B-frames never exist: what comes out is in input order.
	Encode(f *Frame) (*EncodedFrame, error)
	SetBitrate(bps int)
	// RequestKeyFrame: the next Encode returns a key frame no larger than
	// KeyMaxBytes. Called after a PLI; never on a timer.
	RequestKeyFrame()
	Close() error
}

// Capturer hands out the screen. It is used from one goroutine, and that
// goroutine is locked to its OS thread by the implementation's own rules.
type Capturer interface {
	// Name: "dxgi" or "gdi", for the counters.
	Name() string
	// Next waits up to timeout for a picture that differs from the last one.
	// nil, nil = nothing changed in that time. The returned picture is valid
	// until the next call.
	Next(timeout time.Duration) (*BGRA, error)
	Close() error
}
