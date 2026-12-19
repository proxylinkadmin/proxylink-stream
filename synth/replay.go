// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package synth

import (
	"errors"
	"hash/crc32"
	"os"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Replay implements media.Encoder by handing out, frame after
// frame, the access units of a REAL H.264 stream (Annex B, as an encoder
// wrote it: x264 here, the PC's Media Foundation encoder through encprobe
// -h264 on a test PC). It is how an end-to-end harness measures what a slicing
// choice costs on the wire with real frame sizes and NAL shapes. It ignores
// the bitrate it is asked for; a key frame request restarts the stream at
// its first frame (an IDR). Not for anything but tests.
type Replay struct {
	aus  [][]byte
	keys []bool
	i    int
	mu   sync.Mutex
	when map[uint32]time.Time // NAL-body CRC -> the newest capture time it was handed out at
	key  bool
}

// LoadReplay reads an Annex B file and cuts it into access units.
func LoadReplay(path string) (*Replay, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	aus := SplitAccessUnits(b)
	if len(aus) == 0 {
		return nil, errors.New("replay: no access unit in " + path)
	}
	r := &Replay{aus: aus, when: map[uint32]time.Time{}}
	for _, a := range aus {
		r.keys = append(r.keys, hasIDR(a))
	}
	if !r.keys[0] {
		return nil, errors.New("replay: the stream does not start with an IDR")
	}
	return r, nil
}

// Frames is the number of access units in the file.
func (r *Replay) Frames() int { return len(r.aus) }

// AU returns access unit i.
func (r *Replay) AU(i int) []byte { return r.aus[i] }

func (r *Replay) Codec() media.Codec { return media.H264 }
func (r *Replay) Name() string       { return "replay-h264" }
func (r *Replay) SetBitrate(int)     {}
func (r *Replay) RequestKeyFrame()   { r.mu.Lock(); r.key = true; r.mu.Unlock() }
func (r *Replay) Close() error       { return nil }

func (r *Replay) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.key || r.i >= len(r.aus) {
		r.i, r.key = 0, false
	}
	a := r.aus[r.i]
	k := r.keys[r.i]
	r.i++
	r.when[BodyCRC(a)] = f.Captured
	return &media.EncodedFrame{Codec: media.H264, Data: a, Key: k, Captured: f.Captured}, nil
}

// CapturedOf is a test viewer's capture-time hook: when the frame with these
// bytes was last handed out. Frames whose bytes repeat (an unchanged screen
// can encode to the same P-frame every MaxFrameNum frames) map to the newest
// one, which is right as long as delivery takes less than that period.
func (r *Replay) CapturedOf(data []byte) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.when[BodyCRC(data)]
	return t, ok
}

// nals calls f with the body (after the start code) of every NAL unit.
func nals(b []byte, f func(body []byte)) {
	start := -1
	for i := 0; i+2 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			if start >= 0 {
				end := i
				if end > start && b[end-1] == 0 { // a four-byte start code's leading zero
					end--
				}
				f(b[start:end])
			}
			start = i + 3
			i += 2
		}
	}
	if start >= 0 && start < len(b) {
		f(b[start:])
	}
}

// BodyCRC: CRC-32 of the NAL bodies, so three- and four-byte start codes and
// a STAP-A round trip (SPS/PPS) give the same key.
func BodyCRC(b []byte) uint32 {
	h := crc32.NewIEEE()
	nals(b, func(body []byte) { h.Write(body) })
	return h.Sum32()
}

func hasIDR(au []byte) bool {
	idr := false
	nals(au, func(body []byte) {
		if len(body) > 0 && body[0]&0x1f == 5 {
			idr = true
		}
	})
	return idr
}

// SplitAccessUnits cuts an Annex B stream into access units: a new one
// begins at an AUD, SPS, PPS or SEI after a slice, or at a slice whose
// first_mb_in_slice is 0 (its first bit, ue(v) of 0, is 1) after a slice.
func SplitAccessUnits(b []byte) [][]byte {
	var out [][]byte
	var cur []byte
	slice := false
	nals(b, func(body []byte) {
		if len(body) == 0 {
			return
		}
		t := body[0] & 0x1f
		newAU := false
		switch {
		case t == 6 || t == 7 || t == 8 || t == 9:
			newAU = slice
		case t == 1 || t == 5:
			newAU = slice && len(body) > 1 && body[1]&0x80 != 0
		}
		if newAU {
			out = append(out, cur)
			cur, slice = nil, false
		}
		cur = append(cur, 0, 0, 0, 1)
		cur = append(cur, body...)
		if t == 1 || t == 5 {
			slice = true
		}
	})
	if slice {
		out = append(out, cur)
	}
	return out
}
