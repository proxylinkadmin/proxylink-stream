// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright 2011 The Go Authors. All rights reserved.
// Portions Copyright (c) 2010, The WebM Project authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

// Transforms. The inverse ones are normative (RFC 6386 sections 14.3, 14.4)
// and follow golang.org/x/image/vp8. fdct4 is libvpx's vp8_short_fdct4x4_c in
// Go. fwht4 is our own: any transform whose inverse is close will do.

func clip8(i int32) uint8 {
	if i < 0 {
		return 0
	}
	if i > 255 {
		return 255
	}
	return uint8(i)
}

// fdct4 is the forward 4x4 DCT of a residual block (raster order in, raster
// order out), scaled as the format's inverse expects.
func fdct4(in *[16]int32, out *[16]int32) {
	var t [16]int32
	for i := 0; i < 4; i++ {
		a := (in[4*i+0] + in[4*i+3]) * 8
		b := (in[4*i+1] + in[4*i+2]) * 8
		c := (in[4*i+1] - in[4*i+2]) * 8
		d := (in[4*i+0] - in[4*i+3]) * 8
		t[4*i+0] = a + b
		t[4*i+2] = a - b
		t[4*i+1] = (c*2217 + d*5352 + 14500) >> 12
		t[4*i+3] = (d*2217 - c*5352 + 7500) >> 12
	}
	for i := 0; i < 4; i++ {
		a := t[i] + t[12+i]
		b := t[4+i] + t[8+i]
		c := t[4+i] - t[8+i]
		d := t[i] - t[12+i]
		out[i] = (a + b + 7) >> 4
		out[8+i] = (a - b + 7) >> 4
		v := (c*2217 + d*5352 + 12000) >> 16
		if d != 0 {
			v++
		}
		out[4+i] = v
		out[12+i] = (d*2217 - c*5352 + 51000) >> 16
	}
}

// fwht4 is the forward Walsh-Hadamard transform of the sixteen luma DC
// values of a macroblock.
func fwht4(in *[16]int32, out *[16]int32) {
	var t [16]int32
	for i := 0; i < 4; i++ {
		a := in[4*i+0] + in[4*i+3]
		b := in[4*i+1] + in[4*i+2]
		c := in[4*i+1] - in[4*i+2]
		d := in[4*i+0] - in[4*i+3]
		t[4*i+0] = a + b
		t[4*i+1] = d + c
		t[4*i+2] = a - b
		t[4*i+3] = d - c
	}
	for i := 0; i < 4; i++ {
		a := t[i] + t[12+i]
		b := t[4+i] + t[8+i]
		c := t[4+i] - t[8+i]
		d := t[i] - t[12+i]
		// The inverse divides by 8 after multiplying by 16 in total, so the
		// forward divides by 2, rounding to nearest.
		out[i] = half(a + b)
		out[4+i] = half(d + c)
		out[8+i] = half(a - b)
		out[12+i] = half(d - c)
	}
}

func half(v int32) int32 {
	if v < 0 {
		return -((-v + 1) >> 1)
	}
	return (v + 1) >> 1
}

// iwht4 is the inverse WHT: sixteen Y2 coefficients (raster) to the DC
// coefficient of each of the sixteen luma blocks.
func iwht4(c *[16]int32, dc *[16]int32) {
	var m [16]int32
	for i := 0; i < 4; i++ {
		a0 := c[0+i] + c[12+i]
		a1 := c[4+i] + c[8+i]
		a2 := c[4+i] - c[8+i]
		a3 := c[0+i] - c[12+i]
		m[0+i] = a0 + a1
		m[8+i] = a0 - a1
		m[4+i] = a3 + a2
		m[12+i] = a3 - a2
	}
	for i := 0; i < 4; i++ {
		d := m[0+i*4] + 3
		a0 := d + m[3+i*4]
		a1 := m[1+i*4] + m[2+i*4]
		a2 := m[1+i*4] - m[2+i*4]
		a3 := d - m[3+i*4]
		dc[i*4+0] = int32(int16((a0 + a1) >> 3))
		dc[i*4+1] = int32(int16((a3 + a2) >> 3))
		dc[i*4+2] = int32(int16((a0 - a1) >> 3))
		dc[i*4+3] = int32(int16((a3 - a2) >> 3))
	}
}

// idctAdd adds the inverse DCT of c (raster) to the 4x4 block of pred at
// p[off:], row stride ps, and stores the clipped result at d[doff:], stride ds.
func idctAdd(c *[16]int32, p []byte, off, ps int, d []byte, doff, ds int) {
	const (
		c1 = 85627
		c2 = 35468
	)
	var m [4][4]int32
	for i := 0; i < 4; i++ {
		a := c[i] + c[8+i]
		b := c[i] - c[8+i]
		cc := (c[4+i]*c2)>>16 - (c[12+i]*c1)>>16
		dd := (c[4+i]*c1)>>16 + (c[12+i]*c2)>>16
		m[i][0] = a + dd
		m[i][1] = b + cc
		m[i][2] = b - cc
		m[i][3] = a - dd
	}
	for j := 0; j < 4; j++ {
		dc := m[0][j] + 4
		a := dc + m[2][j]
		b := dc - m[2][j]
		cc := (m[1][j]*c2)>>16 - (m[3][j]*c1)>>16
		dd := (m[1][j]*c1)>>16 + (m[3][j]*c2)>>16
		pr := p[off+j*ps : off+j*ps+4 : off+j*ps+4]
		dr := d[doff+j*ds : doff+j*ds+4 : doff+j*ds+4]
		dr[0] = clip8(int32(pr[0]) + (a+dd)>>3)
		dr[1] = clip8(int32(pr[1]) + (b+cc)>>3)
		dr[2] = clip8(int32(pr[2]) + (b-cc)>>3)
		dr[3] = clip8(int32(pr[3]) + (a-dd)>>3)
	}
}
