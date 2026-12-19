// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package packetize

import (
	"bytes"
	"math/rand"
	"testing"
	"time"

	"github.com/pion/rtp/codecs"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

func nal(typ byte, n int, r *rand.Rand) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(16 + r.Intn(200)) // never 0: no start code inside
	}
	b[0] = 0x60 | typ
	return b
}

func annexB(nals ...[]byte) []byte {
	var out []byte
	for _, n := range nals {
		out = append(out, 0, 0, 0, 1)
		out = append(out, n...)
	}
	return out
}

func TestH264EveryPacketFitsAndTheFrameComesBackWhole(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, size := range []int{1, 50, 1179, 1180, 1181, 5000, 60000} {
		sps, pps, idr := nal(7, 20, r), nal(8, 6, r), nal(5, size, r)
		p, _ := New(media.H264, 65530, 1000) // the sequence number wraps inside the frame
		pk := p.Packets(&media.EncodedFrame{Codec: media.H264, Data: annexB(sps, pps, idr), Key: true, Captured: time.Unix(5, 0)})
		if len(pk) == 0 {
			t.Fatal("no packets")
		}
		var got []byte
		d := &codecs.H264Packet{}
		for i, k := range pk {
			raw, _ := k.Marshal()
			if len(raw)+8 > MTU {
				t.Fatalf("size %d: packet %d is %d bytes + 8 of extension, over %d", size, i, len(raw), MTU)
			}
			if k.SequenceNumber != uint16(65530+i) {
				t.Fatalf("sequence number %d at %d", k.SequenceNumber, i)
			}
			if k.Marker != (i == len(pk)-1) {
				t.Fatalf("marker on packet %d of %d", i, len(pk))
			}
			if k.Timestamp != pk[0].Timestamp {
				t.Fatal("timestamp differs inside a frame")
			}
			b, err := d.Unmarshal(k.Payload)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, b...)
		}
		if !bytes.Equal(got, annexB(sps, pps, idr)) {
			t.Fatalf("size %d: frame did not come back whole (%d vs %d bytes)", size, len(got), len(annexB(sps, pps, idr)))
		}
	}
}

func TestVP8EveryPacketFitsAndTheFrameComesBackWhole(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	p, _ := New(media.VP8, 10, 0)
	for _, size := range []int{1, 1176, 1177, 1178, 30000} {
		data := make([]byte, size)
		r.Read(data)
		pk := p.Packets(&media.EncodedFrame{Codec: media.VP8, Data: data, Captured: time.Unix(5, 0)})
		var got []byte
		for i, k := range pk {
			raw, _ := k.Marshal()
			if len(raw)+8 > MTU {
				t.Fatalf("packet of %d bytes", len(raw))
			}
			d := &codecs.VP8Packet{}
			b, err := d.Unmarshal(k.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if (d.S == 1) != (i == 0) {
				t.Fatalf("start bit on packet %d", i)
			}
			got = append(got, b...)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("size %d: frame did not come back whole", size)
		}
	}
}

func TestTimestampFollowsCaptureTime(t *testing.T) {
	p, _ := New(media.VP8, 0, 4_294_967_000) // wraps
	t0 := time.Unix(100, 0)
	a := p.Timestamp(t0)
	b := p.Timestamp(t0.Add(time.Second / 30))
	if b-a != 3000 {
		t.Fatalf("one frame at 30/s is %d ticks, want 3000", b-a)
	}
	if c := p.Timestamp(t0.Add(time.Second)); c-a != 90000 {
		t.Fatalf("one second is %d ticks", c-a)
	}
}

func TestWrongCodecGivesNothing(t *testing.T) {
	p, _ := New(media.VP8, 0, 0)
	if p.Packets(&media.EncodedFrame{Codec: media.H264, Data: []byte{1}}) != nil {
		t.Fatal("packets for another codec")
	}
	if _, err := New("AV1", 0, 0); err == nil {
		t.Fatal("unknown codec accepted")
	}
}

// The packet count of a frame follows its NAL units, not its
// bytes. The same 3000 bytes of a still P-frame cost 15 packets as 15
// slices (the shape one hardware encoder gave in a load test) and 3 as one slice; a small frame as
// one slice is ONE packet. VP8 has no such unit on the wire: its packet
// count is the frame's size over the MTU, whatever its token partitions.
func TestPacketsFollowSlicesNotBytes(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	split := func(total, n int) []byte {
		var nals [][]byte
		for i := 0; i < n; i++ {
			nals = append(nals, nal(1, total/n, r))
		}
		return annexB(nals...)
	}
	for _, c := range []struct {
		name          string
		data          []byte
		slices, wantP int
	}{
		{"still, 15 slices of 40 bytes", split(600, 15), 15, 15},
		{"still, one slice of 600 bytes", split(600, 1), 1, 1},
		{"3000 bytes as 15 slices", split(3000, 15), 15, 15},
		{"3000 bytes as one slice", split(3000, 1), 1, 3},
		{"60000 bytes as 19 slices", split(60000, 19), 19, 19 * 3},
		{"60000 bytes as one slice", split(60000, 1), 1, 52},
	} {
		tot, sl := media.H264NALs(c.data)
		if tot != c.slices || sl != c.slices {
			t.Fatalf("%s: counted %d units, %d slices", c.name, tot, sl)
		}
		p, _ := New(media.H264, 0, 0)
		pk := p.Packets(&media.EncodedFrame{Codec: media.H264, Data: c.data, Captured: time.Unix(5, 0)})
		if len(pk) != c.wantP {
			t.Errorf("%s: %d packets, want %d", c.name, len(pk), c.wantP)
		}
		t.Logf("%-32s %6d bytes -> %3d packets", c.name, len(c.data), len(pk))
	}
	p, _ := New(media.VP8, 0, 0)
	for size, want := range map[int]int{600: 1, 3000: 3, 60000: 52} {
		data := make([]byte, size)
		r.Read(data)
		if n := len(p.Packets(&media.EncodedFrame{Codec: media.VP8, Data: data, Captured: time.Unix(5, 0)})); n != want {
			t.Errorf("VP8 %d bytes: %d packets, want %d", size, n, want)
		}
	}
}
