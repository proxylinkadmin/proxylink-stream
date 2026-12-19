// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import "sync"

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
func convertRows(dst *Frame, src *BGRA, w, from, to int) {
	cw := w / 2
	for p := from; p < to; p++ {
		y := p * 2
		s0 := src.Pix[y*src.Stride : y*src.Stride+w*4 : y*src.Stride+w*4]
		s1 := src.Pix[(y+1)*src.Stride : (y+1)*src.Stride+w*4 : (y+1)*src.Stride+w*4]
		y0 := dst.Y[y*dst.StrideY : y*dst.StrideY+w : y*dst.StrideY+w]
		y1 := dst.Y[(y+1)*dst.StrideY : (y+1)*dst.StrideY+w : (y+1)*dst.StrideY+w]
		u := dst.U[p*dst.StrideC : p*dst.StrideC+cw : p*dst.StrideC+cw]
		v := dst.V[p*dst.StrideC : p*dst.StrideC+cw : p*dst.StrideC+cw]
		for c := 0; c < cw; c++ {
			a := s0[c*8 : c*8+8 : c*8+8]
			b := s1[c*8 : c*8+8 : c*8+8]
			b00, g00, r00 := int32(a[0]), int32(a[1]), int32(a[2])
			b01, g01, r01 := int32(a[4]), int32(a[5]), int32(a[6])
			b10, g10, r10 := int32(b[0]), int32(b[1]), int32(b[2])
			b11, g11, r11 := int32(b[4]), int32(b[5]), int32(b[6])
			yy0 := y0[c*2 : c*2+2 : c*2+2]
			yy1 := y1[c*2 : c*2+2 : c*2+2]
			yy0[0] = uint8((66*r00+129*g00+25*b00+128)>>8 + 16)
			yy0[1] = uint8((66*r01+129*g01+25*b01+128)>>8 + 16)
			yy1[0] = uint8((66*r10+129*g10+25*b10+128)>>8 + 16)
			yy1[1] = uint8((66*r11+129*g11+25*b11+128)>>8 + 16)
			r := (r00 + r01 + r10 + r11 + 2) >> 2
			g := (g00 + g01 + g10 + g11 + 2) >> 2
			bl := (b00 + b01 + b10 + b11 + 2) >> 2
			u[c] = uint8((-38*r-74*g+112*bl+128)>>8 + 128)
			v[c] = uint8((112*r-94*g-18*bl+128)>>8 + 128)
		}
	}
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
		u := f.U[y*f.StrideC : y*f.StrideC+cw]
		v := f.V[y*f.StrideC : y*f.StrideC+cw : y*f.StrideC+cw]
		o := uv[y*w : y*w+2*cw : y*w+2*cw]
		for x := range u {
			o[2*x] = u[x]
			o[2*x+1] = v[x]
		}
	}
	return n
}
