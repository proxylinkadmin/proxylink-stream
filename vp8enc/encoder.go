// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright (c) 2010, The WebM Project authors. All rights reserved.
// Portions Copyright 2011 The Go Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

// Package vp8enc is a small VP8 encoder in pure Go, written for the
// streamer from RFC 6386, with parts that follow libvpx and
// golang.org/x/image/vp8 (see NOTICE). It exists so that a software video path
// can live inside our own binary: no cgo, no DLL, nothing fetched at install.
//
// What it is, plainly:
//
//   - Key frames (first frame, RequestKeyFrame) and inter frames that
//     reference only the previous picture. Golden and altref are written by
//     key frames only and never referenced.
//   - Every inter macroblock is ZEROMV from the previous picture plus a
//     residual, or intra (16x16 DC/V/H/TM). THERE IS NO MOTION SEARCH. A
//     window dragged across the screen or a film costs far more bits here
//     than in libvpx. Screen content that mostly stands still is the case it
//     is built for.
//   - No loop filter, no segmentation, no probability updates of any kind:
//     an inter frame depends on the previous picture's pixels and on nothing
//     else (refresh_entropy_probs = 0).
//   - Unchanged macroblocks are skipped, so a static screen costs a few
//     bytes a frame. Macroblocks whose reconstruction is still coarse are
//     refined in later frames while the bit budget allows.
//   - Optional periodic intra refresh: a band of macroblock columns is coded
//     intra in every inter frame so that the whole width is renewed every
//     RefreshPeriod frames. Never a periodic key frame.
//
// The reconstruction the encoder keeps is bit-exact with what a conforming
// decoder produces; the tests prove that against two decoders.
package vp8enc

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

const (
	qFloor = 8 // finest quantiser index the rate control uses

	selNone    = 0
	selChanged = 1 // the source changed since this macroblock was last coded
	selRefine  = 2 // unchanged at the source, reconstruction still coarse
	selBand    = 3 // intra refresh band

	modeDC = 0
	modeV  = 1
	modeH  = 2
	modeTM = 3
)

type quantSet struct {
	y1ac, y2dc, y2ac, uvdc, uvac      int32
	iy1ac, iy2dc, iy2ac, iuvdc, iuvac int32
}

var quants [128]quantSet

func init() {
	inv := func(q int32) int32 { return 65536/q + 1 }
	for q := 0; q < 128; q++ {
		s := &quants[q]
		s.y1ac = int32(dequantTableAC[q])
		s.y2dc = int32(dequantTableDC[q]) * 2
		s.y2ac = int32(dequantTableAC[q]) * 155 / 100
		if s.y2ac < 8 {
			s.y2ac = 8
		}
		uq := q
		if uq > 117 {
			uq = 117
		}
		s.uvdc = int32(dequantTableDC[uq])
		s.uvac = int32(dequantTableAC[q])
		s.iy1ac, s.iy2dc, s.iy2ac, s.iuvdc, s.iuvac = inv(s.y1ac), inv(s.y2dc), inv(s.y2ac), inv(s.uvdc), inv(s.uvac)
	}
}

type mbInfo struct {
	nz     uint32 // bit b: block b has a coded coefficient (0-15 Y, 16-19 U, 20-23 V, 24 Y2)
	sad    uint32
	sel    uint8
	intra  bool
	dirty  bool // source changed and not yet coded
	ymode  uint8
	uvmode uint8
}

// Encoder implements media.Encoder.
type Encoder struct {
	cfg      media.EncoderConfig
	w, h     int
	mbw, mbh int
	stride   int // luma stride of the padded planes (mbw*16)
	cstride  int

	srcY, srcU, srcV []byte // latest source picture, padded to whole macroblocks
	recY, recU, recV []byte // reconstruction, updated in place

	mbs    []mbInfo
	levels []int16 // per macroblock 25 blocks x 16 quantised levels in scan order
	eobs   []uint8 // per macroblock 25 blocks: scan position after the last non-zero level
	mbQ    []uint8 // quantiser index the macroblock's reconstruction was last made with
	hist   [128]int

	bitrate atomic.Int64
	wantKey atomic.Bool

	workers int
	nParts  int

	started    bool
	frameNo    int // inter frames since the last key frame
	refCursor  int
	lastQ      int
	keyOverCap bool

	// rate control
	buf      float64 // bits sent beyond the budget so far (negative = credit)
	kInter   float64 // bits * qstep per unit of SAD
	kRef     float64 // bits * qstep per refined macroblock
	kIntraMB float64 // bits * qstep per intra macroblock of the band
	kKey     float64 // bytes * qstep of the last key frame

	first boolEnc
	parts [8]boolEnc
	out   []byte

	catBytes [4]int64
}

// New makes an encoder for pictures of exactly cfg.W x cfg.H (both even).
func New(cfg media.EncoderConfig) (*Encoder, error) {
	if cfg.W < 16 || cfg.H < 16 || cfg.W > 16383 || cfg.H > 16383 || cfg.W&1 != 0 || cfg.H&1 != 0 {
		return nil, fmt.Errorf("vp8enc: size %dx%d not supported (even, 16 to 16383)", cfg.W, cfg.H)
	}
	if cfg.FPS <= 0 {
		cfg.FPS = 30
	}
	if cfg.BitrateBps <= 0 {
		return nil, errors.New("vp8enc: bitrate must be positive")
	}
	e := &Encoder{cfg: cfg, w: cfg.W, h: cfg.H}
	e.mbw, e.mbh = (cfg.W+15)/16, (cfg.H+15)/16
	e.stride, e.cstride = e.mbw*16, e.mbw*8
	n := e.mbw * e.mbh
	e.srcY = make([]byte, e.stride*e.mbh*16)
	e.srcU = make([]byte, e.cstride*e.mbh*8)
	e.srcV = make([]byte, e.cstride*e.mbh*8)
	e.recY = make([]byte, len(e.srcY))
	e.recU = make([]byte, len(e.srcU))
	e.recV = make([]byte, len(e.srcV))
	e.mbs = make([]mbInfo, n)
	e.levels = make([]int16, n*400)
	e.eobs = make([]uint8, n*25)
	e.mbQ = make([]uint8, n)
	e.bitrate.Store(int64(cfg.BitrateBps))
	e.workers = runtime.GOMAXPROCS(0)
	if e.workers > 8 {
		e.workers = 8
	}
	e.nParts = 1
	if e.mbh >= 16 {
		e.nParts = 4
	}
	e.kInter, e.kRef, e.kIntraMB = 2.0, 6000, 20000
	return e, nil
}

func (e *Encoder) Codec() media.Codec { return media.VP8 }
func (e *Encoder) Name() string       { return "vp8-go" }
func (e *Encoder) Close() error       { return nil }

// SetBitrate may be called from any goroutine.
func (e *Encoder) SetBitrate(bps int) {
	if bps > 0 {
		e.bitrate.Store(int64(bps))
	}
}

// RequestKeyFrame may be called from any goroutine.
func (e *Encoder) RequestKeyFrame() { e.wantKey.Store(true) }

// SetWorkers sets how many goroutines the encoder may use (1 = none of its
// own). The output does not depend on it.
func (e *Encoder) SetWorkers(n int) {
	if n < 1 {
		n = 1
	}
	if n > 8 {
		n = 8
	}
	e.workers = n
}

// LastQ is the quantiser index (0 finest, 127 coarsest) of the last frame.
func (e *Encoder) LastQ() int { return e.lastQ }

// LastKeyOverCap says that the last key frame was larger than KeyMaxBytes
// even at the coarsest quantiser.
func (e *Encoder) LastKeyOverCap() bool { return e.keyOverCap }

// Recon returns a copy of the encoder's reconstruction of the last picture
// it coded: exactly what a decoder shows.
func (e *Encoder) Recon() *media.Frame {
	f := &media.Frame{W: e.w, H: e.h, StrideY: e.w, StrideC: e.w / 2}
	f.Y = make([]byte, e.w*e.h)
	f.U = make([]byte, (e.w/2)*(e.h/2))
	f.V = make([]byte, (e.w/2)*(e.h/2))
	for y := 0; y < e.h; y++ {
		copy(f.Y[y*e.w:(y+1)*e.w], e.recY[y*e.stride:])
	}
	cw := e.w / 2
	for y := 0; y < e.h/2; y++ {
		copy(f.U[y*cw:(y+1)*cw], e.recU[y*e.cstride:])
		copy(f.V[y*cw:(y+1)*cw], e.recV[y*e.cstride:])
	}
	return f
}

// par runs fn(g) for g in [0, n) on up to e.workers goroutines.
func (e *Encoder) par(n int, fn func(g int)) {
	if n > e.workers {
		n = e.workers
	}
	if n <= 1 {
		fn(0)
		return
	}
	var wg sync.WaitGroup
	wg.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer wg.Done()
			fn(g)
		}(g)
	}
	wg.Wait()
}

// rowsPar calls fn(row) for every macroblock row, rows spread over workers.
func (e *Encoder) rowsPar(fn func(row int)) {
	n := e.workers
	if n > e.mbh {
		n = e.mbh
	}
	if n <= 1 {
		for r := 0; r < e.mbh; r++ {
			fn(r)
		}
		return
	}
	e.par(n, func(g int) {
		for r := g; r < e.mbh; r += n {
			fn(r)
		}
	})
}

// Encode codes one picture. nil, nil means the rate control dropped it.
func (e *Encoder) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	if f == nil || f.W != e.w || f.H != e.h {
		return nil, fmt.Errorf("vp8enc: frame is not %dx%d", e.w, e.h)
	}
	if f.StrideY < e.w || f.StrideC < e.w/2 || len(f.Y) < f.StrideY*(e.h-1)+e.w ||
		len(f.U) < f.StrideC*(e.h/2-1)+e.w/2 || len(f.V) < f.StrideC*(e.h/2-1)+e.w/2 {
		return nil, errors.New("vp8enc: frame planes too short")
	}
	e.ingest(f, !e.started)
	key := !e.started || e.wantKey.Swap(false)
	var data []byte
	if key {
		data = e.encodeKey()
		e.started = true
	} else {
		data = e.encodeInter()
		if data == nil {
			return nil, nil
		}
	}
	out := make([]byte, len(data))
	copy(out, data)
	return &media.EncodedFrame{Codec: media.VP8, Data: out, Key: key, Captured: f.Captured}, nil
}

// ---------------------------------------------------------------- ingest

func equalRows(a, b []byte) bool { return string(a) == string(b) }

// ingest copies the picture into the padded source planes and marks the
// macroblocks whose pixels differ from the previous picture.
func (e *Encoder) ingest(f *media.Frame, all bool) {
	cw, ch := e.w/2, e.h/2
	e.rowsPar(func(r int) {
		y0, y1 := r*16, r*16+16
		if y1 > e.h {
			y1 = e.h
		}
		c0, c1 := r*8, r*8+8
		if c1 > ch {
			c1 = ch
		}
		if !all {
			same := true
			for y := y0; y < y1 && same; y++ {
				same = equalRows(f.Y[y*f.StrideY:y*f.StrideY+e.w], e.srcY[y*e.stride:y*e.stride+e.w])
			}
			for y := c0; y < c1 && same; y++ {
				same = equalRows(f.U[y*f.StrideC:y*f.StrideC+cw], e.srcU[y*e.cstride:y*e.cstride+cw]) &&
					equalRows(f.V[y*f.StrideC:y*f.StrideC+cw], e.srcV[y*e.cstride:y*e.cstride+cw])
			}
			if same {
				return
			}
		}
		for mbx := 0; mbx < e.mbw; mbx++ {
			x0, x1 := mbx*16, mbx*16+16
			if x1 > e.w {
				x1 = e.w
			}
			u0, u1 := mbx*8, mbx*8+8
			if u1 > cw {
				u1 = cw
			}
			diff := all
			for y := y0; y < y1 && !diff; y++ {
				diff = !equalRows(f.Y[y*f.StrideY+x0:y*f.StrideY+x1], e.srcY[y*e.stride+x0:y*e.stride+x1])
			}
			for y := c0; y < c1 && !diff; y++ {
				diff = !equalRows(f.U[y*f.StrideC+u0:y*f.StrideC+u1], e.srcU[y*e.cstride+u0:y*e.cstride+u1]) ||
					!equalRows(f.V[y*f.StrideC+u0:y*f.StrideC+u1], e.srcV[y*e.cstride+u0:y*e.cstride+u1])
			}
			if diff {
				e.mbs[r*e.mbw+mbx].dirty = true
			}
		}
		// Something in this row of macroblocks changed: take the whole row
		// (copying equal bytes over themselves costs less than many small
		// copies) and repeat the last column and line into the padding.
		copyPad(e.srcY, e.stride, f.Y, f.StrideY, e.w, y0, y1, r*16+16)
		copyPad(e.srcU, e.cstride, f.U, f.StrideC, cw, c0, c1, r*8+8)
		copyPad(e.srcV, e.cstride, f.V, f.StrideC, cw, c0, c1, r*8+8)
	})
}

// copyPad copies the visible lines [y0,y1) of width w into dst, repeats the
// last pixel of each line up to the padded width ds, and repeats the last
// line down to yEnd.
func copyPad(dst []byte, ds int, src []byte, ss int, w, y0, y1, yEnd int) {
	for y := y0; y < y1; y++ {
		d := dst[y*ds : y*ds+ds]
		copy(d[:w], src[y*ss:y*ss+w])
		for x := w; x < ds; x++ {
			d[x] = d[w-1]
		}
	}
	last := dst[(y1-1)*ds : (y1-1)*ds+ds]
	for y := y1; y < yEnd; y++ {
		copy(dst[y*ds:y*ds+ds], last)
	}
}

// ---------------------------------------------------------------- macroblock

type scratch struct {
	pred  [256]byte
	predU [64]byte
	predV [64]byte
	alt   [256]byte
	altU  [64]byte
	altV  [64]byte
	coef  [16][16]int32
	res   [256]int32
}

// quantize works as libvpx's fast quantiser does (vp8_fast_quantize_b).
func quantize(c, iq, rnd int32) int32 {
	a := c
	if a < 0 {
		a = -a
	}
	l := ((a + rnd) * iq) >> 16
	if l > 2047 {
		l = 2047
	}
	if c < 0 {
		return -l
	}
	return l
}

// codeMB transforms, quantises and reconstructs one macroblock. For an inter
// macroblock the prediction is the previous reconstruction at the same
// place (which is what the reconstruction planes still hold). It fills the
// macroblock's levels, end-of-block positions and nz bits and overwrites the
// reconstruction.
func (e *Encoder) codeMB(mbx, mby int, intra bool, qs *quantSet, sc *scratch) {
	mi := mby*e.mbw + mbx
	mb := &e.mbs[mi]
	yo := mby*16*e.stride + mbx*16
	co := mby*8*e.cstride + mbx*8
	stride, cstride := e.stride, e.cstride
	mb.intra = intra
	if intra {
		e.predictIntra(mbx, mby, mb, sc)
	} else {
		for j := 0; j < 16; j++ {
			copy(sc.pred[j*16:j*16+16], e.recY[yo+j*stride:])
		}
		for j := 0; j < 8; j++ {
			copy(sc.predU[j*8:j*8+8], e.recU[co+j*cstride:])
			copy(sc.predV[j*8:j*8+8], e.recV[co+j*cstride:])
		}
	}
	bias := int32(38)
	if intra {
		bias = 48
	}
	lv := (*[400]int16)(e.levels[mi*400 : mi*400+400])
	eob := (*[25]uint8)(e.eobs[mi*25 : mi*25+25])
	var nz uint32
	var res, dq [16]int32
	var y2in, y2c, dcs [16]int32
	coef := &sc.coef

	// Luma: forward DCT of the sixteen blocks. A block whose residual is so
	// small that every AC level would quantise to zero (|AC| <= 0.854*SAD+2,
	// see the forward transform) is not transformed at all; only its DC,
	// which goes into the Y2 block, is taken from the sum.
	acZero := (qs.y1ac*5 - 24)
	var flat uint32
	rm := &sc.res
	for j := 0; j < 16; j++ {
		s := (*[16]byte)(e.srcY[yo+j*stride : yo+j*stride+16])
		p := (*[16]byte)(sc.pred[j*16 : j*16+16])
		r := (*[16]int32)(rm[j*16 : j*16+16])
		for i := 0; i < 16; i++ {
			r[i] = int32(s[i]) - int32(p[i])
		}
	}
	for b := 0; b < 16; b++ {
		o := (b>>2)*64 + (b&3)*4
		r0 := (*[4]int32)(rm[o : o+4])
		r1 := (*[4]int32)(rm[o+16 : o+20])
		r2 := (*[4]int32)(rm[o+32 : o+36])
		r3 := (*[4]int32)(rm[o+48 : o+52])
		res = [16]int32{r0[0], r0[1], r0[2], r0[3], r1[0], r1[1], r1[2], r1[3], r2[0], r2[1], r2[2], r2[3], r3[0], r3[1], r3[2], r3[3]}
		var sum, abs int32
		for _, v := range res {
			sum += v
			abs += iabs(v)
		}
		if abs*8 < acZero {
			flat |= 1 << uint(b)
			y2in[b] = (8*sum + 7) >> 4
			continue
		}
		fdct4(&res, &coef[b])
		y2in[b] = coef[b][0]
	}
	// Y2: WHT of the DCs, quantise, reconstruct the DCs.
	fwht4(&y2in, &y2c)
	{
		l2 := (*[16]int16)(lv[24*16 : 25*16])
		last := 0
		rdc, rac := (qs.y2dc*48)>>7, (qs.y2ac*48)>>7
		l := quantize(y2c[0], qs.iy2dc, rdc)
		l2[0] = int16(l)
		dq[0] = l * qs.y2dc
		if l != 0 {
			last = 1
		}
		for n := 1; n < 16; n++ {
			z := zigzag[n]
			l := quantize(y2c[z], qs.iy2ac, rac)
			l2[n] = int16(l)
			dq[z] = l * qs.y2ac
			if l != 0 {
				last = n + 1
			}
		}
		eob[24] = uint8(last)
		if last != 0 {
			nz |= 1 << 24
			iwht4(&dq, &dcs)
		}
	}
	rac := (qs.y1ac * bias) >> 7
	for b := 0; b < 16; b++ {
		bx, by := (b&3)*4, (b>>2)*4
		do := yo + by*stride + bx
		last := 0
		if flat&(1<<uint(b)) == 0 {
			l1 := (*[16]int16)(lv[b*16 : b*16+16])
			c := &coef[b]
			for n := 1; n < 16; n++ {
				z := zigzag[n]
				l := quantize(c[z], qs.iy1ac, rac)
				l1[n] = int16(l)
				dq[z] = l * qs.y1ac
				if l != 0 {
					last = n + 1
				}
			}
		}
		eob[b] = uint8(last)
		switch {
		case last != 0:
			nz |= 1 << uint(b)
			dq[0] = dcs[b]
			idctAdd(&dq, sc.pred[:], by*16+bx, 16, e.recY, do, stride)
		case dcs[b] != 0:
			dcAdd((dcs[b]+4)>>3, sc.pred[:], by*16+bx, 16, e.recY, do, stride)
		case intra:
			for j := 0; j < 4; j++ {
				copy(e.recY[do+j*stride:do+j*stride+4], sc.pred[(by+j)*16+bx:])
			}
		}
	}
	// Chroma.
	rdc := (qs.uvdc * bias) >> 7
	rac = (qs.uvac * bias) >> 7
	acZero = qs.uvac*5 - 24
	for pl := 0; pl < 2; pl++ {
		src, rec, pred := e.srcU, e.recU, sc.predU[:]
		if pl == 1 {
			src, rec, pred = e.srcV, e.recV, sc.predV[:]
		}
		for b := 0; b < 4; b++ {
			bx, by := (b&1)*4, (b>>1)*4
			var sum, abs int32
			for j := 0; j < 4; j++ {
				o := co + (by+j)*cstride + bx
				s := src[o : o+4 : o+4]
				p := pred[(by+j)*8+bx : (by+j)*8+bx+4 : (by+j)*8+bx+4]
				r0 := int32(s[0]) - int32(p[0])
				r1 := int32(s[1]) - int32(p[1])
				r2 := int32(s[2]) - int32(p[2])
				r3 := int32(s[3]) - int32(p[3])
				res[j*4+0], res[j*4+1], res[j*4+2], res[j*4+3] = r0, r1, r2, r3
				sum += r0 + r1 + r2 + r3
				abs += iabs(r0) + iabs(r1) + iabs(r2) + iabs(r3)
			}
			blk := 16 + pl*4 + b
			l1 := (*[16]int16)(lv[blk*16 : blk*16+16])
			do := co + by*cstride + bx
			last := 0
			if abs*8 < acZero {
				l := quantize((8*sum+7)>>4, qs.iuvdc, rdc)
				l1[0] = int16(l)
				if l != 0 {
					last = 1
					dcAdd((l*qs.uvdc+4)>>3, pred, by*8+bx, 8, rec, do, cstride)
				}
			} else {
				c := &coef[0]
				fdct4(&res, c)
				l := quantize(c[0], qs.iuvdc, rdc)
				l1[0] = int16(l)
				dq[0] = l * qs.uvdc
				if l != 0 {
					last = 1
				}
				for n := 1; n < 16; n++ {
					z := zigzag[n]
					l := quantize(c[z], qs.iuvac, rac)
					l1[n] = int16(l)
					dq[z] = l * qs.uvac
					if l != 0 {
						last = n + 1
					}
				}
				if last != 0 {
					idctAdd(&dq, pred, by*8+bx, 8, rec, do, cstride)
				}
			}
			eob[blk] = uint8(last)
			if last != 0 {
				nz |= 1 << uint(blk)
			} else if intra {
				for j := 0; j < 4; j++ {
					copy(rec[do+j*cstride:do+j*cstride+4], pred[(by+j)*8+bx:])
				}
			}
		}
	}
	mb.nz = nz
}

func iabs(v int32) int32 {
	if v < 0 {
		return -v
	}
	return v
}

// dcAdd adds the constant v to a 4x4 block of pred and stores it clipped:
// what the inverse DCT gives when only the DC coefficient is set.
func dcAdd(v int32, p []byte, off, ps int, d []byte, doff, ds int) {
	for j := 0; j < 4; j++ {
		pr := p[off+j*ps : off+j*ps+4 : off+j*ps+4]
		dr := d[doff+j*ds : doff+j*ds+4 : doff+j*ds+4]
		dr[0] = clip8(int32(pr[0]) + v)
		dr[1] = clip8(int32(pr[1]) + v)
		dr[2] = clip8(int32(pr[2]) + v)
		dr[3] = clip8(int32(pr[3]) + v)
	}
}

// ---------------------------------------------------------------- intra prediction

func sad(a, b []byte) uint32 {
	var s uint32
	b = b[:len(a)]
	for i, v := range a {
		d := int32(v) - int32(b[i])
		if d < 0 {
			d = -d
		}
		s += uint32(d)
	}
	return s
}

// predN fills dst (n x n, stride n) with the given intra mode. above and
// left hold the neighbouring pixels (127 and 129 where there is no
// neighbour), tl the corner.
func predN(mode uint8, dst []byte, n int, above, left []byte, tl byte, haveAbove, haveLeft bool) {
	switch mode {
	case modeDC:
		var v uint32
		shift := uint(3)
		if n == 16 {
			shift = 4
		}
		switch {
		case haveAbove && haveLeft:
			for i := 0; i < n; i++ {
				v += uint32(above[i]) + uint32(left[i])
			}
			v = (v + uint32(n)) >> (shift + 1)
		case haveAbove:
			for i := 0; i < n; i++ {
				v += uint32(above[i])
			}
			v = (v + uint32(n)/2) >> shift
		case haveLeft:
			for i := 0; i < n; i++ {
				v += uint32(left[i])
			}
			v = (v + uint32(n)/2) >> shift
		default:
			v = 128
		}
		for i := range dst[:n*n] {
			dst[i] = byte(v)
		}
	case modeV:
		for j := 0; j < n; j++ {
			copy(dst[j*n:j*n+n], above[:n])
		}
	case modeH:
		for j := 0; j < n; j++ {
			r := dst[j*n : j*n+n]
			for i := range r {
				r[i] = left[j]
			}
		}
	case modeTM:
		for j := 0; j < n; j++ {
			d := int32(left[j]) - int32(tl)
			r := dst[j*n : j*n+n]
			for i := range r {
				r[i] = clip8(d + int32(above[i]))
			}
		}
	}
}

// edges collects the pixels above and to the left of an n x n block at
// offset o of a plane, with the format's substitutes at the picture edge.
func edges(rec []byte, stride, o, n int, haveAbove, haveLeft bool, above, left []byte) (tl byte) {
	if haveAbove {
		copy(above[:n], rec[o-stride:o-stride+n])
	} else {
		for i := 0; i < n; i++ {
			above[i] = 127
		}
	}
	if haveLeft {
		for j := 0; j < n; j++ {
			left[j] = rec[o+j*stride-1]
		}
	} else {
		for j := 0; j < n; j++ {
			left[j] = 129
		}
	}
	switch {
	case !haveAbove:
		return 127
	case !haveLeft:
		return 129
	}
	return rec[o-stride-1]
}

// predictIntra chooses the 16x16 luma mode and the chroma mode by least
// absolute difference and leaves the predictions in sc.
func (e *Encoder) predictIntra(mbx, mby int, mb *mbInfo, sc *scratch) {
	yo := mby*16*e.stride + mbx*16
	co := mby*8*e.cstride + mbx*8
	ha, hl := mby > 0, mbx > 0
	var above, left [16]byte
	var src [256]byte
	for j := 0; j < 16; j++ {
		copy(src[j*16:j*16+16], e.srcY[yo+j*e.stride:])
	}
	tl := edges(e.recY, e.stride, yo, 16, ha, hl, above[:], left[:])
	best := ^uint32(0)
	for m := uint8(0); m < 4; m++ {
		predN(m, sc.alt[:], 16, above[:], left[:], tl, ha, hl)
		if s := sad(src[:], sc.alt[:]); s < best {
			best = s
			mb.ymode = m
			sc.pred = sc.alt
		}
	}
	var au, lu, av, lv [8]byte
	var su, sv [64]byte
	for j := 0; j < 8; j++ {
		copy(su[j*8:j*8+8], e.srcU[co+j*e.cstride:])
		copy(sv[j*8:j*8+8], e.srcV[co+j*e.cstride:])
	}
	tlu := edges(e.recU, e.cstride, co, 8, ha, hl, au[:], lu[:])
	tlv := edges(e.recV, e.cstride, co, 8, ha, hl, av[:], lv[:])
	best = ^uint32(0)
	for m := uint8(0); m < 4; m++ {
		predN(m, sc.altU[:], 8, au[:], lu[:], tlu, ha, hl)
		predN(m, sc.altV[:], 8, av[:], lv[:], tlv, ha, hl)
		if s := sad(su[:], sc.altU[:]) + sad(sv[:], sc.altV[:]); s < best {
			best = s
			mb.uvmode = m
			sc.predU, sc.predV = sc.altU, sc.altV
		}
	}
}

// ---------------------------------------------------------------- tokens

// putBlock writes the tokens of one block. eob is the scan position after
// the last non-zero level (0 or <= first: nothing to write but "end").
func (b *boolEnc) putBlock(prob *[nBand][nContext][nProb]uint8, ctx uint32, first int, lv []int16, eob int) {
	lv = lv[:16]
	last := eob - 1
	if last < first {
		last = -1
	}
	n := first
	p := &prob[bands[n]][ctx]
	if last < 0 {
		b.put(p[0], false)
		return
	}
	b.put(p[0], true)
	for {
		v := int32(lv[n])
		n++
		if v == 0 {
			b.put(p[1], false)
			p = &prob[bands[n]][0]
			continue
		}
		b.put(p[1], true)
		a := v
		if a < 0 {
			a = -a
		}
		if a == 1 {
			b.put(p[2], false)
			p2 := &prob[bands[n]][1]
			b.put(128, v < 0)
			p = p2
		} else {
			b.put(p[2], true)
			switch {
			case a <= 4:
				b.put(p[3], false)
				if a == 2 {
					b.put(p[4], false)
				} else {
					b.put(p[4], true)
					b.put(p[5], a == 4)
				}
			case a <= 10:
				b.put(p[3], true)
				b.put(p[6], false)
				if a <= 6 {
					b.put(p[7], false)
					b.put(159, a == 6)
				} else {
					b.put(p[7], true)
					b.put(165, (a-7)&2 != 0)
					b.put(145, (a-7)&1 != 0)
				}
			default:
				b.put(p[3], true)
				b.put(p[6], true)
				cat := 0
				switch {
				case a >= 67:
					cat = 3
				case a >= 35:
					cat = 2
				case a >= 19:
					cat = 1
				}
				b.put(p[8], cat >= 2)
				b.put(p[9+cat>>1], cat&1 != 0)
				tab := cat3456[cat]
				x := uint32(a - 3 - (8 << uint(cat)))
				for i, pr := range tab {
					b.put(pr, (x>>uint(len(tab)-1-i))&1 != 0)
				}
			}
			b.put(128, v < 0)
			p = &prob[bands[n]][2]
		}
		if n == 16 {
			return
		}
		if n-1 == last {
			b.put(p[0], false)
			return
		}
		b.put(p[0], true)
	}
}

func (e *Encoder) writeMBTokens(b *boolEnc, mi int, leftNZ, aboveNZ uint32) {
	nz := e.mbs[mi].nz
	lv := e.levels[mi*400 : mi*400+400]
	eob := e.eobs[mi*25 : mi*25+25]
	b.putBlock(&defaultTokenProb[planeY2], (leftNZ>>24)&1+(aboveNZ>>24)&1, 0, lv[24*16:], int(eob[24]))
	for by := 0; by < 4; by++ {
		for bx := 0; bx < 4; bx++ {
			var l, a uint32
			if bx > 0 {
				l = (nz >> uint(by*4+bx-1)) & 1
			} else {
				l = (leftNZ >> uint(by*4+3)) & 1
			}
			if by > 0 {
				a = (nz >> uint((by-1)*4+bx)) & 1
			} else {
				a = (aboveNZ >> uint(12+bx)) & 1
			}
			b.putBlock(&defaultTokenProb[planeY1WithY2], l+a, 1, lv[(by*4+bx)*16:], int(eob[by*4+bx]))
		}
	}
	for base := 16; base <= 20; base += 4 {
		for by := 0; by < 2; by++ {
			for bx := 0; bx < 2; bx++ {
				var l, a uint32
				if bx > 0 {
					l = (nz >> uint(base+by*2)) & 1
				} else {
					l = (leftNZ >> uint(base+by*2+1)) & 1
				}
				if by > 0 {
					a = (nz >> uint(base+bx)) & 1
				} else {
					a = (aboveNZ >> uint(base+2+bx)) & 1
				}
				b.putBlock(&defaultTokenProb[planeUV], l+a, 0, lv[(base+by*2+bx)*16:], int(eob[base+by*2+bx]))
			}
		}
	}
}

// writeTokens writes every token partition; rows go to partition row mod n.
func (e *Encoder) writeTokens() {
	var mu sync.Mutex
	e.catBytes = [4]int64{}
	e.par(e.nParts, func(g int) {
		// With fewer workers than partitions, worker g writes several.
		step := e.workers
		if step > e.nParts {
			step = e.nParts
		}
		if step < 1 {
			step = 1
		}
		var cat [4]int64
		for pi := g; pi < e.nParts; pi += step {
			b := &e.parts[pi]
			b.reset()
			for r := pi; r < e.mbh; r += e.nParts {
				for x := 0; x < e.mbw; x++ {
					mi := r*e.mbw + x
					mb := &e.mbs[mi]
					if mb.nz == 0 {
						continue
					}
					var l, a uint32
					if x > 0 {
						l = e.mbs[mi-1].nz
					}
					if r > 0 {
						a = e.mbs[mi-e.mbw].nz
					}
					before := len(b.buf)
					e.writeMBTokens(b, mi, l, a)
					cat[mb.sel] += int64(len(b.buf) - before)
				}
			}
			b.flush()
		}
		mu.Lock()
		for i := range cat {
			e.catBytes[i] += cat[i]
		}
		mu.Unlock()
	})
}

// ---------------------------------------------------------------- frame assembly

func (e *Encoder) writeHeader(key bool, q int, probSkip, probIntra uint8) {
	b := &e.first
	b.reset()
	if key {
		b.lit(0, 1) // colour space
		b.lit(0, 1) // clamping needed
	}
	b.lit(0, 1) // segmentation off
	b.lit(0, 1) // filter type
	b.lit(0, 6) // loop filter level 0 = off
	b.lit(0, 3) // sharpness
	b.lit(0, 1) // no filter deltas
	n := 0
	for 1<<uint(n) < e.nParts {
		n++
	}
	b.lit(uint32(n), 2)
	b.lit(uint32(q), 7)
	b.lit(0, 5) // no quantiser deltas
	if key {
		b.lit(0, 1) // refresh_entropy_probs (nothing is ever changed)
	} else {
		b.lit(0, 1) // refresh golden
		b.lit(0, 1) // refresh altref
		b.lit(0, 2) // copy to golden: no
		b.lit(0, 2) // copy to altref: no
		b.lit(0, 1) // sign bias golden
		b.lit(0, 1) // sign bias altref
		b.lit(0, 1) // refresh_entropy_probs
		b.lit(1, 1) // refresh last
	}
	for i := range tokenProbUpdateProb {
		for j := range tokenProbUpdateProb[i] {
			for k := range tokenProbUpdateProb[i][j] {
				for l := range tokenProbUpdateProb[i][j][k] {
					b.put(tokenProbUpdateProb[i][j][k][l], false)
				}
			}
		}
	}
	b.lit(1, 1) // mb_no_coeff_skip
	b.lit(uint32(probSkip), 8)
	if !key {
		b.lit(uint32(probIntra), 8)
		b.lit(255, 8) // prob_last: the reference is always LAST
		b.lit(128, 8) // prob_gf, never used
		b.lit(0, 1)   // no luma mode probability update
		b.lit(0, 1)   // no chroma mode probability update
		for i := range mvUpdateProb {
			for _, p := range mvUpdateProb[i] {
				b.put(p, false)
			}
		}
	}
}

func clampProb(n, d int) uint8 {
	if d == 0 {
		return 128
	}
	p := n * 256 / d
	if p < 1 {
		p = 1
	}
	if p > 255 {
		p = 255
	}
	return uint8(p)
}

// assemble writes the whole frame from the macroblock decisions.
func (e *Encoder) assemble(key bool, q int) []byte {
	n := len(e.mbs)
	nonSkip, nIntra := 0, 0
	for i := range e.mbs {
		if e.mbs[i].nz != 0 {
			nonSkip++
		}
		if e.mbs[i].intra {
			nIntra++
		}
	}
	probSkip := clampProb(nonSkip, n)
	probIntra := clampProb(nIntra, n)
	e.writeHeader(key, q, probSkip, probIntra)
	b := &e.first
	for r := 0; r < e.mbh; r++ {
		for x := 0; x < e.mbw; x++ {
			mi := r*e.mbw + x
			mb := &e.mbs[mi]
			b.put(probSkip, mb.nz == 0)
			if key {
				b.put(kfYModeProb[0], true) // not B_PRED
				hOrTM := mb.ymode == modeH || mb.ymode == modeTM
				b.put(kfYModeProb[1], hOrTM)
				if hOrTM {
					b.put(kfYModeProb[3], mb.ymode == modeTM)
				} else {
					b.put(kfYModeProb[2], mb.ymode == modeV)
				}
				putUVMode(b, &kfUVModeProb, mb.uvmode)
				continue
			}
			b.put(probIntra, !mb.intra)
			if !mb.intra {
				b.put(255, false) // LAST
				cnt := 0
				if r > 0 && !e.mbs[mi-e.mbw].intra {
					cnt += 2
				}
				if x > 0 && !e.mbs[mi-1].intra {
					cnt += 2
				}
				if r > 0 && x > 0 && !e.mbs[mi-e.mbw-1].intra {
					cnt++
				}
				b.put(zeroMVProb[cnt], false) // ZEROMV
				continue
			}
			switch mb.ymode {
			case modeDC:
				b.put(yModeProb[0], false)
			case modeV:
				b.put(yModeProb[0], true)
				b.put(yModeProb[1], false)
				b.put(yModeProb[2], false)
			case modeH:
				b.put(yModeProb[0], true)
				b.put(yModeProb[1], false)
				b.put(yModeProb[2], true)
			case modeTM:
				b.put(yModeProb[0], true)
				b.put(yModeProb[1], true)
				b.put(yModeProb[3], false)
			}
			putUVMode(b, &uvModeProb, mb.uvmode)
		}
	}
	b.flush()
	e.writeTokens()

	out := e.out[:0]
	fp := len(b.buf)
	tag := uint32(fp)<<5 | 1<<4 // show_frame, version 0
	if !key {
		tag |= 1
	}
	out = append(out, byte(tag), byte(tag>>8), byte(tag>>16))
	if key {
		out = append(out, 0x9d, 0x01, 0x2a, byte(e.w), byte(e.w>>8), byte(e.h), byte(e.h>>8))
	}
	out = append(out, b.buf...)
	for i := 0; i < e.nParts-1; i++ {
		l := len(e.parts[i].buf)
		out = append(out, byte(l), byte(l>>8), byte(l>>16))
	}
	for i := 0; i < e.nParts; i++ {
		out = append(out, e.parts[i].buf...)
	}
	e.out = out
	return out
}

func putUVMode(b *boolEnc, p *[3]uint8, m uint8) {
	b.put(p[0], m != modeDC)
	if m == modeDC {
		return
	}
	b.put(p[1], m != modeV)
	if m == modeV {
		return
	}
	b.put(p[2], m == modeTM)
}

// ---------------------------------------------------------------- key frames

func qstep(q int) float64 { return float64(dequantTableAC[q]) }

// qForStep returns the finest quantiser index whose step is at least s.
func qForStep(s float64) int {
	for q := qFloor; q < 127; q++ {
		if float64(dequantTableAC[q]) >= s {
			return q
		}
	}
	return 127
}

func (e *Encoder) codeKeyAt(q int) []byte {
	qs := &quants[q]
	var sc scratch
	for r := 0; r < e.mbh; r++ {
		for x := 0; x < e.mbw; x++ {
			mb := &e.mbs[r*e.mbw+x]
			mb.sel = selChanged
			e.codeMB(x, r, true, qs, &sc)
		}
	}
	return e.assemble(true, q)
}

func (e *Encoder) encodeKey() []byte {
	fps := float64(e.cfg.FPS)
	rate := float64(e.bitrate.Load())
	budget := float64(e.cfg.KeyMaxBytes)
	capped := budget > 0
	if !capped {
		budget = rate / 8 * 0.25 // a quarter second of the stream
	}
	q := 56
	if e.kKey > 0 {
		q = qForStep(e.kKey / (budget * 0.85))
	}
	var data []byte
	e.keyOverCap = false
	wentDown := false
	for try := 0; ; try++ {
		data = e.codeKeyAt(q)
		e.kKey = float64(len(data)) * qstep(q)
		if capped && len(data) > e.cfg.KeyMaxBytes {
			if q >= 127 {
				e.keyOverCap = true
				break
			}
			nq := qForStep(e.kKey / (budget * 0.8))
			if nq <= q {
				nq = q + 1
			}
			if try >= 5 {
				nq = 127
			}
			q = nq
			continue
		}
		// Far under the budget on the first try: once, go finer.
		if try == 0 && !wentDown && float64(len(data)) < budget*0.4 && q > qFloor {
			wentDown = true
			nq := qForStep(e.kKey / (budget * 0.7))
			if nq < q {
				q = nq
				continue
			}
		}
		break
	}
	for i := range e.mbs {
		e.mbs[i].dirty = false
		e.mbQ[i] = uint8(q)
	}
	e.hist = [128]int{}
	e.hist[q] = len(e.mbs)
	e.frameNo = 0
	e.lastQ = q
	e.buf += float64(len(data)*8) - rate/fps
	if min := -rate * 0.3; e.buf < min {
		e.buf = min
	}
	return data
}

// ---------------------------------------------------------------- inter frames

func mix(old, sample float64) float64 {
	if sample < old/4 {
		sample = old / 4
	}
	if sample > old*4 {
		sample = old * 4
	}
	return old*0.6 + sample*0.4
}

func (e *Encoder) encodeInter() []byte {
	fps := float64(e.cfg.FPS)
	rate := float64(e.bitrate.Load())
	target := rate / fps
	if e.buf > rate*0.7 {
		// Too far over the budget: send nothing for this picture. What
		// changed stays marked and is coded with the next one.
		e.buf -= target
		return nil
	}
	n := len(e.mbs)
	for i := range e.mbs {
		mb := &e.mbs[i]
		mb.nz, mb.intra, mb.sel = 0, false, selNone
		if mb.dirty {
			mb.sel = selChanged
		}
	}
	// The intra refresh band of this frame.
	nBand := 0
	c0, c1 := 0, 0
	if N := e.cfg.RefreshPeriod; N > 0 {
		k := e.frameNo % N
		c0, c1 = k*e.mbw/N, (k+1)*e.mbw/N
		for r := 0; r < e.mbh; r++ {
			for x := c0; x < c1; x++ {
				e.mbs[r*e.mbw+x].sel = selBand
			}
		}
		nBand = (c1 - c0) * e.mbh
	}
	// How different are the changed macroblocks from what the decoder has?
	sums := make([]uint64, e.mbh)
	cnts := make([]int, e.mbh)
	e.rowsPar(func(r int) {
		var s uint64
		c := 0
		for x := 0; x < e.mbw; x++ {
			mb := &e.mbs[r*e.mbw+x]
			if mb.sel != selChanged {
				continue
			}
			yo := r*16*e.stride + x*16
			var v uint32
			for j := 0; j < 16; j++ {
				v += sad(e.srcY[yo+j*e.stride:yo+j*e.stride+16], e.recY[yo+j*e.stride:])
			}
			mb.sad = v
			s += uint64(v)
			c++
		}
		sums[r], cnts[r] = s, c
	})
	var sumSAD float64
	nChanged := 0
	for r := range sums {
		sumSAD += float64(sums[r])
		nChanged += cnts[r]
	}

	desired := target - e.buf*2/fps
	if desired < target*0.2 {
		desired = target * 0.2
	}
	if desired > target*3 {
		desired = target * 3
	}
	overhead := float64(n)*0.06 + 400
	avail := desired - overhead
	if avail < desired*0.3 {
		avail = desired * 0.3
	}
	numer := e.kInter*sumSAD + e.kIntraMB*float64(nBand)
	coarsest := 0
	for q := 127; q > qFloor; q-- {
		if e.hist[q] != 0 {
			coarsest = q
			break
		}
	}
	q := qFloor
	thr := 0 // refine macroblocks whose mbQ is above this
	if numer > 0 {
		q = qForStep(numer / avail)
		thr = q + q/3 + 3
	}
	if nChanged == 0 {
		// Nothing moved: spend the frame on making the picture better, in
		// three steps so that the whole screen gets readable first.
		lq := qFloor
		switch {
		case coarsest > 56:
			lq = 40
		case coarsest > 24:
			lq = 16
		}
		if lq > q {
			q = lq
		}
		thr = q
	}
	spare := avail - numer/qstep(q)
	nRef := 0
	if coarsest > thr && spare > 0 {
		k := int(spare / (e.kRef / qstep(q)))
		if k < 1 {
			k = 1
		}
		i := e.refCursor
		for scanned := 0; scanned < n && nRef < k; scanned++ {
			mb := &e.mbs[i]
			if mb.sel == selNone && int(e.mbQ[i]) > thr {
				mb.sel = selRefine
				nRef++
			}
			i++
			if i == n {
				i = 0
			}
		}
		e.refCursor = i
	}

	qs := &quants[q]
	if nChanged+nRef > 0 {
		e.rowsPar(func(r int) {
			var sc scratch
			for x := 0; x < e.mbw; x++ {
				s := e.mbs[r*e.mbw+x].sel
				if s == selChanged || s == selRefine {
					e.codeMB(x, r, false, qs, &sc)
				}
			}
		})
	}
	if nBand > 0 {
		var sc scratch
		for r := 0; r < e.mbh; r++ {
			for x := c0; x < c1; x++ {
				e.codeMB(x, r, true, qs, &sc)
			}
		}
	}
	for i := range e.mbs {
		mb := &e.mbs[i]
		if mb.sel == selNone {
			continue
		}
		mb.dirty = false
		e.hist[e.mbQ[i]]--
		e.mbQ[i] = uint8(q)
		e.hist[q]++
	}
	data := e.assemble(false, q)
	e.frameNo++
	e.lastQ = q

	bits := float64(len(data) * 8)
	e.buf += bits - target
	if min := -rate * 0.3; e.buf < min {
		e.buf = min
	}
	qsf := qstep(q)
	if sumSAD > 0 && e.catBytes[selChanged] > 0 {
		e.kInter = mix(e.kInter, float64(e.catBytes[selChanged]*8)*qsf/sumSAD)
	}
	if nRef > 0 {
		e.kRef = mix(e.kRef, float64(e.catBytes[selRefine]*8+int64(nRef)*8)*qsf/float64(nRef))
	}
	if nBand > 0 {
		e.kIntraMB = mix(e.kIntraMB, float64(e.catBytes[selBand]*8+int64(nBand)*16)*qsf/float64(nBand))
	}
	return data
}
