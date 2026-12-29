// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright (c) 2010, The WebM Project authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

import "encoding/binary"

// quantVec is a quantSet as quantMB reads it: rounding, inverse and step of the sixteen coefficients of a block.
type quantVec struct {
	rnd [16]int16
	inv [16]uint16
	q   [16]int16
}

type quantVecs struct{ y, uv, y2 quantVec }

// [0]: from the previous picture, [1]: intra
var vecs [128][2]quantVecs

func init() {
	for q := range vecs {
		s := &quants[q]
		for in, bias := range []int32{38, 48} {
			v := &vecs[q][in]
			for i := 0; i < 16; i++ {
				v.y.rnd[i], v.y.inv[i], v.y.q[i] = int16(s.y1ac*bias>>7), uint16(s.iy1ac), int16(s.y1ac)
				v.uv.rnd[i], v.uv.inv[i], v.uv.q[i] = int16(s.uvac*bias>>7), uint16(s.iuvac), int16(s.uvac)
			}
			for i := 0; i < 16; i++ {
				v.y2.rnd[i], v.y2.inv[i], v.y2.q[i] = int16(s.y2ac*48>>7), uint16(s.iy2ac), int16(s.y2ac)
			}
			v.y2.rnd[0], v.y2.inv[0], v.y2.q[0] = int16(s.y2dc*48>>7), uint16(s.iy2dc), int16(s.y2dc)
			v.y.inv[0] = 0 // luma's DC goes into the Y2 block
			v.uv.rnd[0], v.uv.inv[0], v.uv.q[0] = int16(s.uvdc*bias>>7), uint16(s.iuvdc), int16(s.uvdc)
		}
	}
}

type fastScratch struct {
	coef, dq, lev [256]int16
	eob           [16]uint8
	y2, y2dq      [16]int16
	src, pred     [128]byte // colour: U and V side by side
}

// uvBlock: which of the format's blocks the eight of a U|V pair are, less 16.
var uvBlock = [8]uint8{0, 1, 4, 5, 2, 3, 6, 7}

func pair8(d *[128]byte, u, v []byte, o, stride int) {
	for j := 0; j < 8; j++ {
		*(*[8]byte)(d[j*16:]) = *(*[8]byte)(u[o+j*stride:])
		*(*[8]byte)(d[j*16+8:]) = *(*[8]byte)(v[o+j*stride:])
	}
}

// codeFast is the arithmetic of codeMB with fwdMB, quantMB and invMB; the same levels and the same pixels.
func (e *Encoder) codeFast(mi, yo, co int, intra bool, q *quantSet, sc *scratch) uint32 {
	f := &sc.fast
	in := 0
	predY, ps, po := e.recY, e.stride, yo
	if intra {
		in = 1
		predY, ps, po = sc.pred[:], 16, 0
	}
	v := &vecs[q.idx][in]
	eob := (*[25]uint8)(e.eobs[mi*25:])
	lv := (*[400]int16)(e.levels[mi*400:])
	_, _, _ = e.srcY[yo+15*e.stride+15], e.recY[yo+15*e.stride+15], predY[po+15*ps+15]
	fwdMB(&e.srcY[yo], e.stride, &predY[po], ps, &f.coef[0], 4)
	quantMB(&f.coef[0], 16, &v.y, &lv[0], &f.dq[0], &eob[0])
	y2fwd(&f.coef[0], &f.y2[0])
	quantMB(&f.y2[0], 1, &vecs[q.idx][0].y2, &lv[384], &f.y2dq[0], &eob[24])
	var nz uint32
	if eob[24] != 0 {
		nz = 1 << 24
		y2inv(&f.y2dq[0], &f.dq[0]) // the DC of every block; it is 0 there without
	}
	for b := 0; b < 16; b++ {
		if eob[b] != 0 {
			nz |= 1 << uint(b)
		}
	}
	if nz != 0 || intra {
		invMB(&f.dq[0], &predY[po], ps, &e.recY[yo], e.stride, 4)
	}
	pair8(&f.src, e.srcU, e.srcV, co, e.cstride)
	if intra {
		for j := 0; j < 8; j++ {
			*(*[8]byte)(f.pred[j*16:]) = *(*[8]byte)(sc.predU[j*8:])
			*(*[8]byte)(f.pred[j*16+8:]) = *(*[8]byte)(sc.predV[j*8:])
		}
	} else {
		pair8(&f.pred, e.recU, e.recV, co, e.cstride)
	}
	fwdMB(&f.src[0], 16, &f.pred[0], 16, &f.coef[0], 2)
	quantMB(&f.coef[0], 8, &v.uv, &f.lev[0], &f.dq[0], &f.eob[0])
	var uv uint32
	for i, b := range uvBlock {
		eob[16+b] = f.eob[i]
		if f.eob[i] != 0 {
			uv |= 1 << (16 + b)
			*(*[16]int16)(lv[(16+int(b))*16:]) = *(*[16]int16)(f.lev[i*16:])
		}
	}
	if uv != 0 {
		invMB(&f.dq[0], &f.pred[0], 16, &f.pred[0], 16, 2)
	}
	if uv != 0 || intra {
		for j := 0; j < 8; j++ {
			binary.LittleEndian.PutUint64(e.recU[co+j*e.cstride:], binary.LittleEndian.Uint64(f.pred[j*16:]))
			binary.LittleEndian.PutUint64(e.recV[co+j*e.cstride:], binary.LittleEndian.Uint64(f.pred[j*16+8:]))
		}
	}
	return nz | uv
}
