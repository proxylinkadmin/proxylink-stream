// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"bytes"
	"testing"
)

// formula: the conversion as the comment at the top of convert.go states it, one byte at a time.
func formula(src *BGRA) *Frame {
	f := NewFrame(src.W, src.H)
	at := func(x, y int) (b, g, r int) {
		o := y*src.Stride + 4*x
		return int(src.Pix[o]), int(src.Pix[o+1]), int(src.Pix[o+2])
	}
	for y := 0; y < f.H; y++ {
		for x := 0; x < f.W; x++ {
			b, g, r := at(x, y)
			f.Y[y*f.StrideY+x] = uint8((66*r+129*g+25*b+128)>>8 + 16)
		}
	}
	for y := 0; y < f.H/2; y++ {
		for x := 0; x < f.W/2; x++ {
			var b, g, r int
			for i := 0; i < 4; i++ {
				bb, gg, rr := at(2*x+i%2, 2*y+i/2)
				b, g, r = b+bb, g+gg, r+rr
			}
			b, g, r = (b+2)>>2, (g+2)>>2, (r+2)>>2
			f.U[y*f.StrideC+x] = uint8((-38*r-74*g+112*b+128)>>8 + 128)
			f.V[y*f.StrideC+x] = uint8((112*r-94*g-18*b+128)>>8 + 128)
		}
	}
	return f
}

func same(t *testing.T, what string, a, b *Frame) {
	t.Helper()
	if a.W != b.W || a.H != b.H || !bytes.Equal(a.Y, b.Y) || !bytes.Equal(a.U, b.U) || !bytes.Equal(a.V, b.V) {
		t.Fatalf("%s: another picture", what)
	}
}

func TestTheConversionIsTheFormula(t *testing.T) {
	src := randomBGRA(642, 362)
	// the corners of the colour cube too, where a sum that carried over would show
	for i := 0; i < 64; i++ {
		for c := 0; c < 3; c++ {
			src.Pix[4*i+c] = byte(255 * (i >> c & 1))
			src.Pix[src.Stride+4*i+c] = byte(255 * (i >> c & 1))
		}
	}
	got := NewFrame(642, 362)
	BGRAToI420(got, src)
	same(t, "642x362", got, formula(src))
}

func TestFitPixels(t *testing.T) {
	for _, c := range []struct{ w, h, max, pw, ph int }{
		{2736, 1824, 0, 2736, 1824},         // off
		{1367, 769, 0, 1366, 768},           // off: even, as always
		{1920, 1080, 2_100_000, 1920, 1080}, // it fits
		{1920, 1200, 2_310_000, 1920, 1200},
		{2560, 1440, 2_100_000, 1920, 1080}, // 3/4
		{2736, 1824, 2_300_000, 1824, 1216}, // 2/3
		{2736, 1824, 2_100_000, 1368, 912},  // 1/2
		{3840, 2160, 2_100_000, 1920, 1080},
		{1920, 1080, 1_000_000, 1280, 720},
		{7680, 4320, 2_100_000, 3840, 2160}, // never under a half
		{1366, 768, 500_000, 910, 512},
		{6, 6, 1, 6, 6},
	} {
		if w, h := FitPixels(c.w, c.h, c.max); w != c.pw || h != c.ph {
			t.Errorf("%dx%d at most %d: %dx%d, want %dx%d", c.w, c.h, c.max, w, h, c.pw, c.ph)
		}
	}
}

func TestAHalfPictureIsTheMeanOfFour(t *testing.T) {
	src := randomBGRA(328, 184)
	small := &BGRA{W: 164, H: 92, Stride: 4 * 164, Pix: make([]byte, 4*164*92)}
	for y := 0; y < 92; y++ {
		for x := 0; x < 164; x++ {
			for c := 0; c < 4; c++ {
				o := 2*y*src.Stride + 8*x + c
				small.Pix[y*small.Stride+4*x+c] = byte((int(src.Pix[o]) + int(src.Pix[o+4]) + int(src.Pix[o+src.Stride]) + int(src.Pix[o+src.Stride+4]) + 2) >> 2)
			}
		}
	}
	for _, workers := range []int{1, 3, 1000} {
		var s Scaler
		got := NewFrame(164, 92)
		s.Convert(got, src, workers)
		same(t, "half", got, formula(small))
		if w, h := got.Full(); w != 328 || h != 184 {
			t.Fatalf("Full %dx%d", w, h)
		}
	}
}

// Every step: a picture of one colour keeps it, a picture that gets lighter from left to right and from top to
// bottom stays in its place, and nothing outside the source is read (a stride wider than the row).
func TestASmallerPictureStaysInItsPlace(t *testing.T) {
	for _, z := range [][2]int{{960, 540}, {1367, 769}, {1366, 768}, {9, 9}, {2736, 1824}} {
		for _, max := range []int{z[0] * z[1] * 3 / 5, z[0] * z[1] / 2, 1} {
			w, h := FitPixels(z[0], z[1], max)
			src := solid(z[0], z[1], z[0]*4+20, 200, 100, 50)
			want, got := NewFrame(w, h), NewFrame(w, h)
			BGRAToI420(want, src)
			var s Scaler
			s.Convert(got, src, 2)
			same(t, "one colour", got, want)
			for y := 0; y < z[1]; y++ {
				for x := 0; x < z[0]; x++ {
					v := byte(60*(2*x+1)/z[0] + 60*(2*y+1)/z[1])
					o := y*src.Stride + 4*x
					src.Pix[o], src.Pix[o+1], src.Pix[o+2] = v, v, v
				}
			}
			s.Convert(got, src, 3)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					v := 120*(float64(x)+.5)/float64(w) + 120*(float64(y)+.5)/float64(h)
					if d := float64(got.Y[y*w+x]) - (16 + v*220/256); d > 2.5 || d < -2.5 {
						t.Fatalf("%v to %dx%d: at %d,%d %v away", z, w, h, x, y, d)
					}
				}
			}
		}
	}
}

func benchScale(b *testing.B, w, h, max, workers int) {
	src := randomBGRA(w, h)
	dst := NewFrame(FitPixels(w, h, max))
	var s Scaler
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if dst.W == w {
			BGRAToI420Par(dst, src, workers)
		} else {
			s.Convert(dst, src, workers)
		}
	}
}

func BenchmarkTabletFull(b *testing.B)      { benchScale(b, 2736, 1824, 0, 1) }
func BenchmarkTabletTwoThirds(b *testing.B) { benchScale(b, 2736, 1824, 2_300_000, 1) }
func BenchmarkTabletHalf(b *testing.B)      { benchScale(b, 2736, 1824, 2_100_000, 1) }
func Benchmark1080pTo720p(b *testing.B)     { benchScale(b, 1920, 1080, 1_000_000, 1) }
func Benchmark1440pTo1080p(b *testing.B)    { benchScale(b, 2560, 1440, 2_100_000, 1) }
