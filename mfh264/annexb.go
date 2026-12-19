// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package mfh264 is the Media Foundation H.264 encoder behind media.Encoder:
// the PC's hardware encoder when there is one, Microsoft's software encoder
// otherwise. It ships no codec of ours: it calls the one Windows has.
//
// The Windows part has been compiled and never run. This file is the part
// that needs no Windows (what comes out of the encoder is bytes) and is
// tested on Linux.
package mfh264

import (
	"encoding/binary"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// NAL unit types we look for.
const (
	nalSlice = 1
	nalIDR   = 5
	nalSEI   = 6
	nalSPS   = 7
	nalPPS   = 8
)

// startsWithStartCode: 00 00 01 or 00 00 00 01.
func startsWithStartCode(b []byte) bool {
	return len(b) >= 4 && b[0] == 0 && b[1] == 0 && (b[2] == 1 || (b[2] == 0 && b[3] == 1))
}

// scanAnnexB calls f with the type of every NAL unit of an Annex B stream.
func scanAnnexB(b []byte, f func(nalType byte)) {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			f(b[i+3] & 0x1f)
			i += 3
		}
	}
}

// avccToAnnexB rewrites a buffer of [4-byte big-endian length][NAL]... into
// start-code form. ok is false when the lengths do not tile the buffer
// exactly, i.e. when the buffer is not that format.
func avccToAnnexB(b []byte) (out []byte, ok bool) {
	n := 0
	for i := 0; i < len(b); {
		if i+4 > len(b) {
			return nil, false
		}
		l := int(binary.BigEndian.Uint32(b[i:]))
		if l <= 0 || i+4+l > len(b) {
			return nil, false
		}
		i += 4 + l
		n++
	}
	if n == 0 {
		return nil, false
	}
	out = make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		l := int(binary.BigEndian.Uint32(b[i:]))
		out = append(out, 0, 0, 0, 1)
		out = append(out, b[i+4:i+4+l]...)
		i += 4 + l
	}
	return out, true
}

// unit describes one access unit after normalize.
type unit struct {
	data        []byte
	key         bool // holds an IDR slice
	converted   bool // arrived length-prefixed and was rewritten
	headerAdded bool // SPS/PPS were put in front
	unknown     bool // neither Annex B nor length-prefixed: passed on as it came
	qp          int  // MFSampleExtension_VideoEncodeQP of the output sample, -1 = not set
	nals        int  // NAL units in data
	slices      int  // of which coded slices, types 1 and 5
}

// normalize makes what the encoder handed out into what media.EncodedFrame
// promises: Annex B, with SPS and PPS in front of every IDR.
//
// seqHeader is the stream's SPS+PPS in Annex B form (Media Foundation's
// MF_MT_MPEG_SEQUENCE_HEADER attribute of the output type); it may be empty.
// Whether Media Foundation's H.264 encoders emit Annex B with SPS/PPS inside
// the IDR's sample is believed (Microsoft's documentation of the H.264 video
// encoder says the output is Annex B) and NOT verified by us on any machine:
// that is why this function exists and counts what it had to do.
func normalize(raw, seqHeader []byte) unit {
	u := unit{data: raw}
	if !startsWithStartCode(raw) {
		if conv, ok := avccToAnnexB(raw); ok {
			u.data, u.converted = conv, true
		} else {
			u.unknown = true
			return u
		}
	}
	var idr, sps, pps bool
	scanAnnexB(u.data, func(t byte) {
		switch t {
		case nalIDR:
			idr = true
		case nalSPS:
			sps = true
		case nalPPS:
			pps = true
		}
	})
	u.key = idr
	if idr && !(sps && pps) && startsWithStartCode(seqHeader) {
		d := make([]byte, 0, len(seqHeader)+len(u.data))
		d = append(d, seqHeader...)
		d = append(d, u.data...)
		u.data, u.headerAdded = d, true
	}
	u.nals, u.slices = media.H264NALs(u.data)
	return u
}
