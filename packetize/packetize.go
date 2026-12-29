// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package packetize turns one encoded frame into RTP packets no larger than
// MTU bytes on the wire, RTP header and the transport-wide sequence number
// extension included. 1200 is what fits inside the WireGuard tunnel with
// room to spare ("Network firewalls").
//
// The splitting itself is pion/rtp's (H.264: RFC 6184 single NAL, STAP-A and
// FU-A, packetization-mode 1), VP8's is in vp8.go (RFC 7741). This
// package owns the sequence numbers, the timestamp, the marker bit and the
// size rule, because the pacer and the retransmit cache work on whole
// packets.
package packetize

import (
	"fmt"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

const (
	MTU = 1200
	// reserve: 12 bytes of RTP header, 12 for a one-byte header extension
	// block (the PC leg's 4-byte send time; the viewer leg's 2-byte
	// transport-wide number fits too), and the 10-byte SRTP tag of either leg.
	reserve = 12 + 12 + 10
	// ClockRate of video RTP.
	ClockRate = 90000
)

type Packetizer struct {
	codec media.Codec
	pay   rtp.Payloader
	seq   uint16
	t0    time.Time
	ts0   uint32
	anch  *anchors // VP8 that can be repaired (anchors.go); nil: a picture id only
}

func New(codec media.Codec, firstSeq uint16, firstTS uint32) (*Packetizer, error) {
	p := &Packetizer{codec: codec, seq: firstSeq, ts0: firstTS}
	switch codec {
	case media.H264:
		p.pay = &codecs.H264Payloader{}
	case media.VP8:
		p.pay = &vp8Payloader{}
	default:
		return nil, fmt.Errorf("packetize: codec %q", codec)
	}
	return p, nil
}

// Timestamp maps a capture time to the 90 kHz clock of this stream.
func (p *Packetizer) Timestamp(captured time.Time) uint32 {
	if p.t0.IsZero() {
		p.t0 = captured
	}
	return p.ts0 + uint32((captured.Sub(p.t0)*ClockRate+time.Second/2)/time.Second)
}

// Packets returns the packets of one frame. The last one carries the marker.
// Payload type and SSRC are left 0: the track that sends them fills them in.
func (p *Packetizer) Packets(f *media.EncodedFrame) []*rtp.Packet {
	if f.Codec != p.codec || len(f.Data) == 0 {
		return nil
	}
	ts := p.Timestamp(f.Captured)
	var parts [][]byte
	if p.anch != nil {
		parts = p.anch.payload(MTU-reserve, f)
	} else {
		parts = p.pay.Payload(MTU-reserve, f.Data)
	}
	out := make([]*rtp.Packet, 0, len(parts))
	for i, b := range parts {
		out = append(out, &rtp.Packet{
			Header: rtp.Header{
				Version:        2,
				Marker:         i == len(parts)-1,
				SequenceNumber: p.seq,
				Timestamp:      ts,
			},
			Payload: b,
		})
		p.seq++
	}
	return out
}
