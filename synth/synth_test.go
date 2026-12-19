// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package synth

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// The viewer page's rule, in Go: read the strip back from the luma plane the
// way the viewer page does (4x4 pixels in the middle of each block).
func readStrip(f *media.Frame) (T, C uint32, ok bool) {
	k := float64(f.W) / 1920
	bw := 12 * k
	cy := int(32*k+0.5) / 2
	lum := func(i int) int {
		x := int(float64(i)*bw + bw/2)
		s := 0
		for yy := cy - 2; yy < cy+2; yy++ {
			for xx := x - 2; xx < x+2; xx++ {
				s += int(f.Y[yy*f.StrideY+xx])
			}
		}
		return s / 16
	}
	wh, bl := lum(0), lum(1)
	if wh-bl < 80 {
		return 0, 0, false
	}
	th := (wh + bl) / 2
	var bits [40]byte
	for i := range bits {
		if lum(i+2) > th {
			bits[i] = 1
		}
	}
	want := StripBits(0, 0)
	_ = want
	for i := 0; i < 26; i++ {
		T = T<<1 | uint32(bits[i])
	}
	for i := 26; i < 36; i++ {
		C = C<<1 | uint32(bits[i])
	}
	chk := StripBits(T, C)
	for i := 36; i < 40; i++ {
		if chk[i] != bits[i] {
			return 0, 0, false
		}
	}
	return T, C, true
}

func TestTheStripCarriesTheClockAtEverySize(t *testing.T) {
	for _, sz := range [][2]int{{1920, 1080}, {1280, 720}, {640, 360}} {
		for _, mode := range []string{"idle", "motion", "wall"} {
			s := NewSource(sz[0], sz[1], 1000, mode)
			at := time.UnixMilli(1_765_000_123_456)
			s.Clock = func() time.Time { return at }
			var lastC uint32
			for i := 0; i < 5; i++ {
				at = at.Add(33 * time.Millisecond)
				f, _ := s.Next(0)
				T, C, ok := readStrip(f)
				if !ok {
					t.Fatalf("%v %s: strip not readable", sz, mode)
				}
				if want := uint32(at.UnixMilli() % (1 << 26)); T != want {
					t.Fatalf("%v %s: clock %d, want %d", sz, mode, T, want)
				}
				if i > 0 && C != lastC+1 {
					t.Fatalf("counter %d after %d", C, lastC)
				}
				lastC = C
			}
		}
	}
}

func TestFakeFramesAreCheckedWhole(t *testing.T) {
	for _, c := range []media.Codec{media.H264, media.VP8} {
		e := NewFakeEncoder(c, media.EncoderConfig{W: 640, H: 360, FPS: 30, BitrateBps: 1_000_000, KeyMaxBytes: 20000})
		f := media.NewFrame(640, 360)
		f.Captured = time.UnixMicro(1_765_000_000_123_456)
		a, _ := e.Encode(f)
		if !a.Key || len(a.Data) > 20000 {
			t.Fatalf("%s: first frame key=%v size=%d (cap 20000)", c, a.Key, len(a.Data))
		}
		b, _ := e.Encode(f)
		if b.Key || len(b.Data) < 4000 || len(b.Data) > 4300 {
			t.Fatalf("%s: second frame key=%v size=%d, want about 4166", c, b.Key, len(b.Data))
		}
		fi, ok := CheckFake(c, a.Data)
		if !ok || !fi.Key || fi.N != 1 || !fi.Captured.Equal(f.Captured) {
			t.Fatalf("%s: key frame not read back: %+v %v", c, fi, ok)
		}
		fi, ok = CheckFake(c, b.Data)
		if !ok || fi.Key || fi.N != 2 {
			t.Fatalf("%s: frame not read back: %+v %v", c, fi, ok)
		}
		bad := append([]byte(nil), b.Data...)
		bad[len(bad)-10] ^= 1
		if _, ok := CheckFake(c, bad); ok {
			t.Fatal("damaged frame accepted")
		}
		if _, ok := CheckFake(c, b.Data[:len(b.Data)-1]); ok {
			t.Fatal("short frame accepted")
		}
		e.RequestKeyFrame()
		k, _ := e.Encode(f)
		if !k.Key {
			t.Fatal("no key frame on request")
		}
	}
}
