// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package packetize

import (
	"testing"
	"time"

	"github.com/pion/rtp/codecs"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Every picture has its number, also number 0, which comes again after 32768 pictures (36 minutes at 15 a second).
func TestEveryVP8PictureHasItsNumber(t *testing.T) {
	p, err := New(media.VP8, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	for n := 0; n < 32768+300; n++ {
		size := 10
		if n%8192 < 2 {
			size = 5000 // several packets
		}
		for i, pk := range p.Packets(&media.EncodedFrame{Codec: media.VP8, Data: make([]byte, size), Captured: at}) {
			var v codecs.VP8Packet
			if _, err := v.Unmarshal(pk.Payload); err != nil {
				t.Fatal(err)
			}
			if v.I != 1 || int(v.PictureID) != n&0x7fff || (v.S == 1) != (i == 0) {
				t.Fatalf("picture %d packet %d: has a number %d, number %d, start %d", n, i, v.I, v.PictureID, v.S)
			}
		}
	}
}
