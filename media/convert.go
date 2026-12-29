// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"encoding/binary"
	"sync"
)

// Colour conversion, pure Go, integer math.
//
// BT.601, limited range (Y 16..235, chroma 16..240), the matrix WebRTC
// receivers assume when a stream says nothing else:
//
//	Y = ( 66 R + 129 G +  25 B + 128) >> 8 + 16
//	U = (-38 R -  74 G + 112 B + 128) >> 8 + 128
//	V = (112 R -  94 G -  18 B + 128) >> 8 + 128
//
// Chroma is the conversion of the mean of each 2x2 block.

// BGRAToI420 converts src into dst on the calling goroutine. dst must be
// src's size rounded down to even (NewFrame(src.W, src.H) gives that); an odd
// last column or row of src is dropped. dst.Captured is set from src.
func BGRAToI420(dst *Frame, src *BGRA) {
	BGRAToI420Par(dst, src, 1)
}

// BGRAToI420Par is BGRAToI420 on up to `workers` goroutines, split by bands of
// rows. The result is the same bytes whatever the number of workers.
func BGRAToI420Par(dst *Frame, src *BGRA, workers int) {
	w, h := src.W&^1, src.H&^1
	if dst.W < w {
		w = dst.W
	}
	if dst.H < h {
		h = dst.H
	}
	dst.Captured = src.Captured
	if w <= 0 || h <= 0 {
		return
	}
	pairs := h / 2
	if workers > pairs {
		workers = pairs
	}
	if workers <= 1 {
		convertRows(dst, src, w, 0, pairs)
		return
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		from, to := pairs*i/workers, pairs*(i+1)/workers
		wg.Add(1)
		go func() {
			defer wg.Done()
			convertRows(dst, src, w, from, to)
		}()
	}
	wg.Wait()
}

// convertRows converts row pairs [from, to) (a pair is two picture rows).
func convertRows(dst *Frame, src *BGRA, w, from, to int) { convertPart(dst, src, 0, w, from, to) }

// convertPart converts the pixels [x0, x1) (both even) of the row pairs [from, to).
func convertPart(dst *Frame, src *BGRA, x0, x1, from, to int) {
	n := x1 - x0
	if n <= 0 {
		return
	}
	for p := from; p < to; p++ {
		o0 := 2*p*src.Stride + 4*x0
		o1 := o0 + src.Stride
		s0, s1 := src.Pix[o0:o0+4*n:o0+4*n], src.Pix[o1:o1+4*n:o1+4*n]
		y0, y1 := 2*p*dst.StrideY+x0, (2*p+1)*dst.StrideY+x0
		c := p*dst.StrideC + x0/2
		convertPair(dst.Y[y0:y0+n:y0+n], dst.Y[y1:y1+n:y1+n], dst.U[c:c+n/2:c+n/2], dst.V[c:c+n/2:c+n/2], s0, s1)
	}
}

// convertPair converts two picture rows, 32 or 16 pixels at a time where the processor can (convert_amd64.s).
func convertPair(y0, y1, u, v, s0, s1 []byte) {
	n := 0
	if hasAVX2 && len(y0) >= 32 {
		n = len(y0) &^ 31
		pairAVX2(&y0[0], &y1[0], &u[0], &v[0], &s0[0], &s1[0], n/32)
	}
	if k := (len(y0) - n) / 16; hasSSSE3 && k > 0 {
		pairSSSE3(&y0[n], &y1[n], &u[n/2], &v[n/2], &s0[4*n], &s1[4*n], k)
		n += 16 * k
	}
	if n < len(y0) {
		pairGo(y0[n:], y1[n:], u[n/2:], v[n/2:], s0[4*n:], s1[4*n:])
	}
}

// pairGo converts the two picture rows s0 and s1 into y0 and y1 (an even number of pixels), u and v.
//
// A pixel is read as one number, 0xAARRGGBB, and blue and red are worked on together: they lie 16 bits
// apart and no sum here reaches the other's bits. The bytes are those of the formulas at the top.
func pairGo(y0, y1, u, v, s0, s1 []byte) {
	cw := len(y0) / 2
	u, v = u[:cw], v[:cw]
	for c := 0; c < cw; c++ {
		a := s0[c*8 : c*8+8 : c*8+8]
		b := s1[c*8 : c*8+8 : c*8+8]
		p00, p01 := binary.LittleEndian.Uint32(a), binary.LittleEndian.Uint32(a[4:])
		p10, p11 := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])
		rb00, g00 := p00&maskRB, p00>>8&255
		rb01, g01 := p01&maskRB, p01>>8&255
		rb10, g10 := p10&maskRB, p10>>8&255
		rb11, g11 := p11&maskRB, p11>>8&255
		yy0 := y0[c*2 : c*2+2 : c*2+2]
		yy1 := y1[c*2 : c*2+2 : c*2+2]
		yy0[0] = luma(rb00, g00)
		yy0[1] = luma(rb01, g01)
		yy1[0] = luma(rb10, g10)
		yy1[1] = luma(rb11, g11)
		rb := rb00 + rb01 + rb10 + rb11 + 0x20002
		r := int32(rb >> 18)
		bl := int32(rb >> 2 & 255)
		g := int32((g00 + g01 + g10 + g11 + 2) >> 2)
		u[c] = uint8((-38*r-74*g+112*bl+128)>>8 + 128)
		v[c] = uint8((112*r-94*g-18*bl+128)>>8 + 128)
	}
}

const maskRB = 0x00ff00ff

// luma: rb holds blue in its low half and red in its high half. The product holds 25 B + 66 R in the
// bits 16 to 31 (at most 23205) and nothing carries into them from below (66 B is at most 16830).
func luma(rb, g uint32) uint8 {
	return uint8((uint32(uint64(rb)*(25<<16|66)>>16)&0xffff+129*g+128)>>8 + 16)
}

// NV12Size is the number of bytes of an NV12 picture of f's size with no row
// padding: the Y plane, then one plane of interleaved U and V.
func NV12Size(w, h int) int { return w*h + 2*(w/2)*(h/2) }

// I420ToNV12 writes f as NV12 (stride = width) into dst and returns the bytes
// used. dst must hold NV12Size(f.W, f.H) bytes. Media Foundation encoders take
// NV12; this is a copy of Y and an interleave of the two chroma planes.
func I420ToNV12(dst []byte, f *Frame) int {
	w, h := f.W, f.H
	n := NV12Size(w, h)
	dst = dst[:n]
	for y := 0; y < h; y++ {
		copy(dst[y*w:y*w+w], f.Y[y*f.StrideY:y*f.StrideY+w])
	}
	cw, ch := w/2, h/2
	uv := dst[w*h:]
	for y := 0; y < ch; y++ {
		u := f.U[y*f.StrideC : y*f.StrideC+cw : y*f.StrideC+cw]
		v := f.V[y*f.StrideC : y*f.StrideC+cw : y*f.StrideC+cw]
		o := uv[y*w : y*w+2*cw : y*w+2*cw]
		x := 0
		if hasAVX2 && cw >= 32 {
			x = cw &^ 31
			weaveAVX2(&o[0], &u[0], &v[0], x/32)
		}
		if k := (cw - x) / 16; hasSSSE3 && k > 0 {
			weaveSSE2(&o[2*x], &u[x], &v[x], k)
			x += 16 * k
		}
		for ; x < cw; x++ {
			o[2*x] = u[x]
			o[2*x+1] = v[x]
		}
	}
	return n
}
