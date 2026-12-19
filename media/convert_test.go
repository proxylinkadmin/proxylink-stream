// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"bytes"
	"math/rand"
	"testing"
)

func solid(w, h, stride int, b, g, r byte) *BGRA {
	p := &BGRA{W: w, H: h, Stride: stride, Pix: make([]byte, stride*h)}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			o := y*stride + x*4
			p.Pix[o], p.Pix[o+1], p.Pix[o+2], p.Pix[o+3] = b, g, r, 255
		}
	}
	return p
}

func TestKnownColours(t *testing.T) {
	// BT.601 limited range, the textbook values.
	cases := []struct {
		name    string
		b, g, r byte
		y, u, v byte
	}{
		{"black", 0, 0, 0, 16, 128, 128},
		{"white", 255, 255, 255, 235, 128, 128},
		{"red", 0, 0, 255, 82, 90, 240},
		{"green", 0, 255, 0, 144, 54, 34},
		{"blue", 255, 0, 0, 41, 240, 110},
		{"grey", 128, 128, 128, 126, 128, 128},
	}
	for _, c := range cases {
		src := solid(8, 6, 8*4+12, c.b, c.g, c.r) // a stride wider than the row
		dst := NewFrame(8, 6)
		BGRAToI420(dst, src)
		for i, y := range dst.Y {
			if d := int(y) - int(c.y); d < -1 || d > 1 {
				t.Fatalf("%s: Y[%d] = %d, want %d", c.name, i, y, c.y)
			}
		}
		for i := range dst.U {
			if d := int(dst.U[i]) - int(c.u); d < -1 || d > 1 {
				t.Fatalf("%s: U[%d] = %d, want %d", c.name, i, dst.U[i], c.u)
			}
			if d := int(dst.V[i]) - int(c.v); d < -1 || d > 1 {
				t.Fatalf("%s: V[%d] = %d, want %d", c.name, i, dst.V[i], c.v)
			}
		}
	}
}

func TestOddSizeIsCropped(t *testing.T) {
	src := solid(7, 5, 7*4, 255, 255, 255)
	dst := NewFrame(7, 5)
	if dst.W != 6 || dst.H != 4 {
		t.Fatalf("NewFrame(7,5) = %dx%d", dst.W, dst.H)
	}
	BGRAToI420(dst, src) // must not read or write out of range
	if dst.Y[0] != 235 || dst.Y[len(dst.Y)-1] != 235 {
		t.Fatal("not converted")
	}
}

func randomBGRA(w, h int) *BGRA {
	p := &BGRA{W: w, H: h, Stride: w * 4, Pix: make([]byte, w*h*4)}
	rand.New(rand.NewSource(1)).Read(p.Pix)
	return p
}

func TestParallelEqualsSerial(t *testing.T) {
	src := randomBGRA(322, 186)
	a, b := NewFrame(322, 186), NewFrame(322, 186)
	BGRAToI420(a, src)
	for _, n := range []int{2, 3, 4, 7, 1000} {
		BGRAToI420Par(b, src, n)
		if !bytes.Equal(a.Y, b.Y) || !bytes.Equal(a.U, b.U) || !bytes.Equal(a.V, b.V) {
			t.Fatalf("%d workers give another picture", n)
		}
	}
}

func TestNV12(t *testing.T) {
	f := NewFrame(4, 4)
	for i := range f.Y {
		f.Y[i] = byte(i)
	}
	copy(f.U, []byte{1, 2, 3, 4})
	copy(f.V, []byte{9, 8, 7, 6})
	out := make([]byte, NV12Size(4, 4))
	if n := I420ToNV12(out, f); n != 24 {
		t.Fatalf("n = %d", n)
	}
	if !bytes.Equal(out[:16], f.Y) || !bytes.Equal(out[16:], []byte{1, 9, 2, 8, 3, 7, 4, 6}) {
		t.Fatalf("% d", out)
	}
}

func BenchmarkBGRAToI420_1080p(b *testing.B) {
	src := randomBGRA(1920, 1080)
	dst := NewFrame(1920, 1080)
	b.SetBytes(int64(len(src.Pix)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		BGRAToI420(dst, src)
	}
}

func BenchmarkBGRAToI420_1080p_2workers(b *testing.B) {
	src := randomBGRA(1920, 1080)
	dst := NewFrame(1920, 1080)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		BGRAToI420Par(dst, src, 2)
	}
}

func BenchmarkI420ToNV12_1080p(b *testing.B) {
	f := NewFrame(1920, 1080)
	out := make([]byte, NV12Size(1920, 1080))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		I420ToNV12(out, f)
	}
}
