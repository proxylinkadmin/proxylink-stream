// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"bytes"
	"math/rand"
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

// Both ways, vector and plain, give the bytes of the formula, on every width and on the corners of the colour
// cube, where a sum that carried over would show.
func TestTheConversionIsTheFormula(t *testing.T) {
	defer setVector(hasAVX2, hasSSSE3)
	avx, sse := hasAVX2, hasSSSE3
	t.Logf("AVX2 here: %v, SSSE3: %v", avx, sse)
	for _, vec := range [][2]bool{{avx, sse}, {avx, false}, {false, sse}, {false, false}} {
		setVector(vec[0], vec[1])
		for w := 2; w <= 200; w += 2 {
			src := randomBGRA(w, 6)
			rnd := rand.New(rand.NewSource(int64(w)))
			for i := 0; i < w; i++ { // rows 2 and 3: corners only
				for c := 0; c < 4; c++ {
					src.Pix[2*src.Stride+4*i+c] = byte(255 * rnd.Intn(2))
					src.Pix[3*src.Stride+4*i+c] = src.Pix[2*src.Stride+4*i+c]
				}
			}
			got := NewFrame(w, 6)
			BGRAToI420(got, src)
			if !SamePicture(got, formula(src)) {
				t.Fatalf("vector %v, width %d: not the formula", vec, w)
			}
		}
	}
	// every colour once, in steps of 5, as flat 2x2 blocks
	const n = 52 * 52 * 52
	src := &BGRA{W: 2 * 416, H: 2 * (n/416 + 1), Stride: 8 * 416}
	src.Pix = make([]byte, src.Stride*src.H)
	for i := 0; i < n; i++ {
		x, y := 2*(i%416), 2*(i/416)
		for k := 0; k < 4; k++ {
			o := (y+k/2)*src.Stride + 4*(x+k%2)
			src.Pix[o], src.Pix[o+1], src.Pix[o+2], src.Pix[o+3] = byte(i%52*5), byte(i/52%52*5), byte(i/2704*5), 255
		}
	}
	for _, vec := range [][2]bool{{avx, false}, {false, sse}, {false, false}} {
		setVector(vec[0], vec[1])
		got := NewFrame(src.W, src.H)
		BGRAToI420(got, src)
		if !SamePicture(got, formula(src)) {
			t.Fatalf("the colour cube, %v: not the formula", vec)
		}
	}
}

func TestTheWeaveIsTheWeave(t *testing.T) {
	defer setVector(hasAVX2, hasSSSE3)
	avx, sse := hasAVX2, hasSSSE3
	for w := 2; w <= 300; w += 2 {
		f := NewFrame(w, 4)
		rand.Read(f.Y)
		rand.Read(f.U)
		rand.Read(f.V)
		a, b := make([]byte, NV12Size(w, 4)), make([]byte, NV12Size(w, 4))
		setVector(false, false)
		I420ToNV12(b, f)
		for _, vec := range [][2]bool{{avx, sse}, {avx, false}, {false, sse}} {
			setVector(vec[0], vec[1])
			if I420ToNV12(a, f); !bytes.Equal(a, b) {
				t.Fatalf("width %d, %v", w, vec)
			}
		}
	}
}

// Changes in some rectangles, and only these converted: the frame is the whole conversion's. A missed
// rectangle is seen.
func TestOnlyWhatChangedIsConverted(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	for _, z := range [][2]int{{642, 362}, {641, 361}, {1920, 1080}} {
		src := randomBGRA(z[0], z[1])
		f := NewFrame(z[0], z[1])
		BGRAToI420(f, src)
		for round := 0; round < 60; round++ {
			var parts []Rect
			for k := rnd.Intn(5); k >= 0; k-- {
				x, y := rnd.Intn(z[0]), rnd.Intn(z[1])
				r := Rect{x, y, min(z[0], x+1+rnd.Intn(z[0])), min(z[1], y+1+rnd.Intn(z[1]))}
				if rnd.Intn(2) == 0 {
					r.X1, r.Y1 = min(r.X1, x+1+rnd.Intn(40)), min(r.Y1, y+1+rnd.Intn(5))
				}
				parts = append(parts, r)
				for yy := r.Y0; yy < r.Y1; yy++ {
					rnd.Read(src.Pix[yy*src.Stride+4*r.X0 : yy*src.Stride+4*r.X1])
				}
			}
			ConvertChanged(f, src, append(parts, Rect{-5, -5, 1, 1}, Rect{z[0] - 1, z[1] - 1, z[0] + 9, z[1] + 9}, Rect{9, 9, 9, 9}), 1+round%3)
			whole := NewFrame(z[0], z[1])
			BGRAToI420(whole, src)
			if !SamePicture(f, whole) {
				t.Fatalf("%v round %d: %v gives another picture", z, round, parts)
			}
		}
		src.Pix[100*src.Stride+400] ^= 0x80
		ConvertChanged(f, src, []Rect{{0, 0, 50, 50}}, 1)
		whole := NewFrame(z[0], z[1])
		BGRAToI420(whole, src)
		if SamePicture(f, whole) {
			t.Fatal("a missed change was not seen")
		}
	}
}

func bench(b *testing.B, w, h int, avx, sse bool, f func(*Frame, *BGRA)) {
	defer setVector(hasAVX2, hasSSSE3)
	setVector(avx && hasAVX2, sse && hasSSSE3)
	src, dst := randomBGRA(w, h), NewFrame(w, h)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f(dst, src)
	}
}

func Benchmark1440AVX2(b *testing.B)  { bench(b, 2560, 1440, true, false, BGRAToI420) }
func Benchmark1440SSSE3(b *testing.B) { bench(b, 2560, 1440, false, true, BGRAToI420) }
func Benchmark1440Plain(b *testing.B) { bench(b, 2560, 1440, false, false, BGRAToI420) }
func Benchmark1080AVX2(b *testing.B)  { bench(b, 1920, 1080, true, false, BGRAToI420) }
func Benchmark1080SSSE3(b *testing.B) { bench(b, 1920, 1080, false, true, BGRAToI420) }
func Benchmark1080Plain(b *testing.B) { bench(b, 1920, 1080, false, false, BGRAToI420) }
func Benchmark1440Window(b *testing.B) {
	bench(b, 2560, 1440, true, true, func(f *Frame, s *BGRA) { ConvertChanged(f, s, []Rect{{300, 200, 1020, 720}}, 1) })
}
func Benchmark1440NV12(b *testing.B) {
	out := make([]byte, NV12Size(2560, 1440))
	bench(b, 2560, 1440, true, true, func(f *Frame, s *BGRA) { I420ToNV12(out, f) })
}
func Benchmark1440NV12Plain(b *testing.B) {
	out := make([]byte, NV12Size(2560, 1440))
	bench(b, 2560, 1440, false, false, func(f *Frame, s *BGRA) { I420ToNV12(out, f) })
}

// Repair finds every pixel that is off, wherever the known parts lie, and what it makes is the whole conversion.
func TestRepairFindsEveryWrongPlace(t *testing.T) {
	rnd := rand.New(rand.NewSource(5))
	for i := 0; i < 300; i++ {
		w, h := 2+rnd.Intn(200), 2+rnd.Intn(120)
		src := &BGRA{W: w, H: h, Stride: 4*w + 4*rnd.Intn(5), Entire: true}
		src.Pix = make([]byte, src.Stride*h)
		rnd.Read(src.Pix)
		want, got := NewFrame(w, h), NewFrame(w, h)
		BGRAToI420(want, src)
		BGRAToI420(got, src)
		if n := Repair(got, src, nil, 1+rnd.Intn(4)); n != 0 {
			t.Fatalf("%dx%d: %d pairs of rows wrong in a right picture", w, h, n)
		}
		var known []Rect
		for n := rnd.Intn(4); n > 0; n-- {
			x, y := rnd.Intn(w), rnd.Intn(h)
			known = append(known, Rect{x - 1, y - 1, x + 1 + rnd.Intn(w), y + 1 + rnd.Intn(h)})
		}
		rows := map[int]bool{}
		for n := rnd.Intn(5); n > 0; n-- {
			switch o := rnd.Intn(len(got.Y)); rnd.Intn(3) {
			case 0:
				got.Y[o] ^= 1
				rows[o/got.StrideY/2] = true
			case 1:
				got.U[o/4] ^= 1
				rows[o/4/got.StrideC] = true
			case 2:
				got.V[o/4] ^= 1
				rows[o/4/got.StrideC] = true
			}
		}
		// what is known was converted from this very picture
		ConvertChanged(got, src, known, 1)
		n := Repair(got, src, known, 1+rnd.Intn(4))
		if !SamePicture(got, want) {
			t.Fatalf("%dx%d, known %v: a wrong place stays", w, h, known)
		}
		if n > len(rows) || len(known) == 0 && n > 0 != (len(rows) > 0) {
			t.Fatalf("%dx%d: %d pairs of rows, %d were made wrong", w, h, n, len(rows))
		}
	}
}

func BenchmarkRepair1440(b *testing.B) {
	src := &BGRA{W: 2560, H: 1440, Stride: 2560 * 4, Pix: make([]byte, 2560*4*1440), Entire: true}
	rand.New(rand.NewSource(1)).Read(src.Pix)
	f := NewFrame(2560, 1440)
	BGRAToI420(f, src)
	for _, c := range []struct {
		name  string
		known []Rect
	}{{"nothing known", nil}, {"a page of 2540 by 1300 known", []Rect{{0, 90, 2540, 1390}}}} {
		b.Run(c.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				Repair(f, src, c.known, 1)
			}
		})
	}
}
