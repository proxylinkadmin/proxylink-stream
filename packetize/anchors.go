// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package packetize

import "github.com/proxylinkadmin/proxylink-stream/media"

// VP8 that can be repaired without a key frame.
//
// A browser does not look into a VP8 picture to see what it is made from: it goes by the payload descriptor
// (RFC 7741). With a picture id alone every picture needs the one before it, and after a loss nothing but a key
// frame is taken. With layers it can be said:
//   - an anchor (temporal layer 0, a new TL0PICIDX) needs only the anchor before it: a key frame, or a repair;
//   - every other picture is of layer 1. The first one after an anchor needs only the anchor (the Y bit), the
//     others the one before them.
// That is the truth about key frames and what follows them. A repair (media.EncodedFrame.Repair) is made from
// a picture that was shown later than the anchor before it: whoever decoded everything up to there has it.
// The encoder is asked for a repair only from such a picture (vp8enc/golden.go).

type anchors struct {
	id    uint16
	tl0   uint8
	after bool // the last picture was an anchor
}

const anchorHeader = 6

// Anchors switches a VP8 packetizer to that. Before the first picture.
func (p *Packetizer) Anchors() {
	if p.codec == media.VP8 {
		p.anch = &anchors{}
	}
}

func (a *anchors) payload(max int, f *media.EncodedFrame) [][]byte {
	a.id = (a.id + 1) & 0x7fff
	layer := byte(1 << 6)
	if f.Key || f.Repair {
		a.tl0++
		layer = 0
		a.after = true
	} else if a.after {
		layer |= 1 << 5
		a.after = false
	}
	var out [][]byte
	for d := f.Data; len(d) > 0; {
		n := min(len(d), max-anchorHeader)
		b := make([]byte, anchorHeader+n)
		b[0] = 0x80
		if len(out) == 0 {
			b[0] |= 0x10 // the picture starts here
		}
		b[1] = 0x80 | 0x40 | 0x20 // picture id, TL0PICIDX, layer
		b[2], b[3], b[4], b[5] = 0x80|byte(a.id>>8), byte(a.id), a.tl0, layer
		copy(b[anchorHeader:], d[:n])
		out, d = append(out, b), d[n:]
	}
	return out
}
