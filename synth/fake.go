// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package synth

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// FakeEncoder implements media.Encoder with frames that are the right SIZE
// and SHAPE for the transport tests and hold nothing a decoder could show.
//
//	H264: Annex B. Key = SPS + PPS + one NAL of type 5; otherwise one NAL of type 1.
//	VP8:  the 3-byte frame tag (bit 0 = 0 on a key frame), on a key frame
//	      the start code and a size, then the body.
//
// Body: "PLFK" + 4 hex fields (frame number, body length, capture time in
// microseconds, CRC-32 of the filler) + filler without zero bytes.
type FakeEncoder struct {
	codec    media.Codec
	cfg      media.EncoderConfig
	bps      atomic.Int64
	key      atomic.Bool
	n        uint32
	seed     uint32
	KeyRatio int // a key frame is this many times an ordinary frame (before the cap)
	// StillBps: when > 0, ordinary frames are sized for
	// min(the told rate, StillBps): an encoder on a still screen (NVENC on
	// a test PC sent 100-300 kbit/s whatever it was told). 0 = the told rate.
	StillBps atomic.Int64
	// NeedBps: when > 0 and the screen moves (StillBps 0), what a
	// moving screen needs for every frame (a test PC at 3440x1440: about 4.3
	// Mbit/s for 28-30 fps). Told less, the encoder keeps each frame's size
	// and makes fewer of them, FPS x told / NeedBps (that PC: told 1.5M,
	// about 10 fps). 0 = every frame, sized for the told rate.
	NeedBps atomic.Int64
	credit  float64
}

func NewFakeEncoder(codec media.Codec, cfg media.EncoderConfig) *FakeEncoder {
	e := &FakeEncoder{codec: codec, cfg: cfg, seed: 99, KeyRatio: 12}
	e.bps.Store(int64(cfg.BitrateBps))
	e.key.Store(true)
	return e
}

func (e *FakeEncoder) Codec() media.Codec { return e.codec }
func (e *FakeEncoder) Name() string       { return "fake-" + string(e.codec) }
func (e *FakeEncoder) SetBitrate(bps int) { e.bps.Store(int64(bps)) }
func (e *FakeEncoder) RequestKeyFrame()   { e.key.Store(true) }
func (e *FakeEncoder) Close() error       { return nil }

const fakeHead = 4 + 8 + 8 + 16 + 8

func (e *FakeEncoder) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	key := e.key.Load()
	bps := e.bps.Load()
	need := e.NeedBps.Load()
	moving := need > 0 && e.StillBps.Load() == 0
	if moving && !key {
		if bps < need {
			e.credit += float64(bps) / float64(need)
			if e.credit < 1 {
				return nil, nil // a frame the encoder could not afford (the counter does not move)
			}
			e.credit--
		} else {
			e.credit = 0
		}
	}
	if moving {
		bps = need
	}
	key = e.key.Swap(false) || key
	e.n++
	if still := e.StillBps.Load(); still > 0 && still < bps {
		bps = still
	}
	size := int(bps) / 8 / e.cfg.FPS
	if key {
		size *= e.KeyRatio
		if e.cfg.KeyMaxBytes > 0 && size > e.cfg.KeyMaxBytes-64 {
			size = e.cfg.KeyMaxBytes - 64
		}
	}
	if size < fakeHead+8 {
		size = fakeHead + 8
	}
	fill := make([]byte, size-fakeHead)
	for i := range fill {
		e.seed = e.seed*1664525 + 1013904223
		fill[i] = byte(16 + (e.seed>>16)%224)
	}
	body := make([]byte, 0, size)
	body = append(body, fmt.Sprintf("PLFK%08x%08x%016x%08x", e.n, len(fill), f.Captured.UnixMicro(), crc32.ChecksumIEEE(fill))...)
	body = append(body, fill...)

	var out []byte
	switch e.codec {
	case media.H264:
		if key {
			out = append(out, 0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x40, 0x50, 0x1e, 0xd0)
			out = append(out, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80)
			out = append(out, 0, 0, 0, 1, 0x65)
		} else {
			out = append(out, 0, 0, 0, 1, 0x41)
		}
	case media.VP8:
		if key {
			out = append(out, 0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, byte(e.cfg.W), byte(e.cfg.W>>8), byte(e.cfg.H), byte(e.cfg.H>>8))
		} else {
			out = append(out, 0x11, 0x02, 0x00)
		}
	}
	out = append(out, body...)
	return &media.EncodedFrame{Codec: e.codec, Data: out, Key: key, Captured: f.Captured}, nil
}

// FakeInfo is what CheckFake reads back.
type FakeInfo struct {
	N        uint32
	Key      bool
	Captured time.Time
}

// CheckFake says whether data is one whole, undamaged frame of a FakeEncoder.
func CheckFake(codec media.Codec, data []byte) (FakeInfo, bool) {
	var fi FakeInfo
	i := bytes.Index(data, []byte("PLFK"))
	if i < 0 || len(data) < i+fakeHead {
		return fi, false
	}
	var n, ln, crc uint32
	var us int64
	if _, err := fmt.Sscanf(string(data[i+4:i+fakeHead]), "%08x%08x%016x%08x", &n, &ln, &us, &crc); err != nil {
		return fi, false
	}
	fill := data[i+fakeHead:]
	if uint32(len(fill)) != ln || crc32.ChecksumIEEE(fill) != crc {
		return fi, false
	}
	fi.N = n
	fi.Captured = time.UnixMicro(us)
	switch codec {
	case media.H264:
		fi.Key = bytes.Contains(data[:i], []byte{0, 0, 1, 0x65})
	case media.VP8:
		fi.Key = len(data) > 0 && data[0]&1 == 0
	}
	return fi, true
}
