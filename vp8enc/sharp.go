// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright 2011 The Go Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

import (
	"math"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Sharp intra coding (SetSharp). The first version of this encoder predicted a macroblock only as a whole and
// wrote its coefficients with the format's default probabilities. A page of text is the worst case for both.
// With sharp on
//   - each 4x4 block of a macroblock may have its own prediction (B_PRED, ten modes);
//   - the coefficients' probabilities are counted from the picture itself and sent with it. They hold for this
//     picture only, so that a picture still depends on nothing but the pictures it is made from.
//
// Both cost processor time, up to twice that of the picture. So they are for key frames, repairs and what rests: what
// moves (a scroll, a film) is coded as without sharp, and the PC has the time for more pictures.

type tokProbs = [nPlane][nBand][nContext][nProb]uint8
type tokCounts [nPlane][nBand][nContext][nProb][2]uint32

type sharp struct {
	probs  tokProbs // of the picture in hand
	y2L    []bool   // whether the macroblock leaves a set Y2 context to its right neighbour
	y2A    []bool   // and to the one below
	counts [8]tokCounts
	cost   tokProbs // what the choice of modes reckons with: the last picture's
	extra  [8]int64 // bits at fixed probabilities, per partition

	// key frames and what comes after them (keyplan.go)
	focus  atomic.Int64 // where the person looks: x<<32 | y in macroblocks, -1: not known
	when   []int64      // when the source of a macroblock last changed (ns)
	order  []int32      // the macroblocks by how near they are to the focus
	fine   []bool       // of a key frame: coded sharp, not as a mosaic
	kFine  float64      // bits * qstep per unit of detail, of a macroblock coded sharp without the old picture
	segQ   [2]int       // quantiser of the two segments; segQ[1] == 0: one for the whole picture
	segP   uint8
	kept   keyKept
	moved  atomic.Bool // the source changed since the last key frame
	last   KeyPlan
	target int // the quantiser index a picture is brought to first, everywhere

	owed    float64   // bits of the line that belong to what waits and were not used for it yet (waits, mosaicShare)
	passing bool      // the page moves, and nothing but a mosaic is made anew (passes)
	passed  time.Time // when it last did

	lean  bool // the picture in hand is neither a key frame nor a repair: what changed in it moves
	anew  int  // macroblocks of it that rest and are coded anew, block by block (sharpen)
	plain bool // it is written with the format's own probabilities, and no macroblock of it is coded block by block
}

// passes: most of the page is on its way, or was a moment ago. A picture that repeats the one before is part of a
// scroll too when the next one moves on. What is coarse then is not made anew: it would be thrown away. A mosaic is.
func (e *Encoder) passes(changed int) {
	s := e.sh
	if e.mv.dy != 0 || changed*8 > len(e.mbs) {
		s.passed, s.passing = e.mv.at, true
		return
	}
	s.passing = s.passing && e.mv.at.Sub(s.passed) < passed
}

// passed: so long after the last movement the page stands.
const passed = 150 * time.Millisecond

// byBlocks: an intra macroblock of this kind may be coded block by block.
func (e *Encoder) byBlocks(sel uint8) bool {
	return e.sh != nil && (sel == selRefine || sel == selChanged && !e.sh.lean)
}

// SetSharp switches it on. Before the first picture only, and only together with SetMotion.
func (e *Encoder) SetSharp() {
	if e.started || e.mv == nil {
		return
	}
	n := len(e.mbs)
	e.sh = &sharp{probs: defaultTokenProb, cost: defaultTokenProb, y2L: make([]bool, n), y2A: make([]bool, n),
		when: make([]int64, n), order: make([]int32, n), fine: make([]bool, n), kFine: 1.6, target: keyQ}
	e.sh.focus.Store(-1)
	e.gold = &golden{ref: [2]refPic{e.newRef(), e.newRef()}}
}

// bitCost[p]: what a zero costs at probability p/256, in 1/256 bit. A one costs bitCost[256-p].
var bitCost [257]int32

func init() {
	bitCost[0] = 8 * 256
	for p := 1; p <= 256; p++ {
		bitCost[p] = int32(math.Round(-math.Log2(float64(p)/256) * 256))
	}
}

func costOf(p uint8, bit bool) int32 {
	if bit {
		return bitCost[256-int(p)]
	}
	return bitCost[p]
}

var bModeCost [nBModes]int32 // inter pictures
var kfBModeCost [nBModes][nBModes][nBModes]int32

func init() {
	for m := uint8(0); m < nBModes; m++ {
		walkBMode(m, func(i int, bit bool) { bModeCost[m] += costOf(bModeProb[i], bit) })
		for a := range kfBModeProb {
			for l := range kfBModeProb[a] {
				walkBMode(m, func(i int, bit bool) { kfBModeCost[a][l][m] += costOf(kfBModeProb[a][l][i], bit) })
			}
		}
	}
}

// walkBMode gives the decisions that write mode m: which probability, and the bit.
func walkBMode(m uint8, f func(i int, bit bool)) {
	f(0, m != bDC)
	if m == bDC {
		return
	}
	f(1, m != bTM)
	if m == bTM {
		return
	}
	f(2, m != bVE)
	if m == bVE {
		return
	}
	switch m {
	case bHE, bRD, bVR:
		f(3, false)
		f(4, m != bHE)
		if m != bHE {
			f(5, m == bVR)
		}
	default:
		f(3, true)
		f(6, m != bLD)
		if m == bLD {
			return
		}
		f(7, m != bVL)
		if m == bVL {
			return
		}
		f(8, m == bHU)
	}
}

func putBMode(b *boolEnc, p *[9]uint8, m uint8) {
	walkBMode(m, func(i int, bit bool) { b.put(p[i], bit) })
}

// impliedB: what a macroblock predicted as a whole counts as for its neighbours' contexts in a key frame.
var impliedB = [4]uint8{modeDC: bDC, modeV: bVE, modeH: bHE, modeTM: bTM}

func (mb *mbInfo) bAt(i int) uint8 {
	if mb.bpred {
		return mb.bm[i]
	}
	return impliedB[mb.ymode]
}

// ctxB: the modes above and to the left of block i of macroblock mi. Outside the picture: DC.
func (e *Encoder) ctxB(mi, mbx, mby, i int) (a, l uint8) {
	mb := &e.mbs[mi]
	switch {
	case i >= 4:
		a = mb.bm[i-4]
	case mby > 0:
		a = e.mbs[mi-e.mbw].bAt(i + 12)
	}
	switch {
	case i&3 != 0:
		l = mb.bm[i-1]
	case mbx > 0:
		l = e.mbs[mi-1].bAt(i + 3)
	}
	return a, l
}

// edge4 is what a 4x4 block is predicted from: the left column from the bottom up, the corner, the eight
// pixels above and above right.
type edge4 [13]int32

// pred4: the ten modes, as in golang.org/x/image/vp8 (predfunc.go).
func pred4(m uint8, g *edge4, d *[16]byte) {
	s, r, q, p, a := g[0], g[1], g[2], g[3], g[4]
	b, c, dd, e, f, gg, h, i := g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12]
	t := func(x, y, z int32) byte { return byte((x + 2*y + z + 2) >> 2) }
	u := func(x, y int32) byte { return byte((x + y + 1) >> 1) }
	switch m {
	case bDC:
		v := byte((s + r + q + p + b + c + dd + e + 4) >> 3)
		for k := range d {
			d[k] = v
		}
	case bTM:
		for j, l := range [4]int32{p, q, r, s} {
			d[j*4], d[j*4+1], d[j*4+2], d[j*4+3] = clip8(l-a+b), clip8(l-a+c), clip8(l-a+dd), clip8(l-a+e)
		}
	case bVE:
		v := [4]byte{t(a, b, c), t(b, c, dd), t(c, dd, e), t(dd, e, f)}
		for j := 0; j < 16; j += 4 {
			d[j], d[j+1], d[j+2], d[j+3] = v[0], v[1], v[2], v[3]
		}
	case bHE:
		for j, v := range [4]byte{t(a, p, q), t(p, q, r), t(q, r, s), t(r, s, s)} {
			d[j*4], d[j*4+1], d[j*4+2], d[j*4+3] = v, v, v, v
		}
	case bRD:
		srq, rqp, qpa, pab, abc, bcd, cde := t(s, r, q), t(r, q, p), t(q, p, a), t(p, a, b), t(a, b, c), t(b, c, dd), t(c, dd, e)
		*d = [16]byte{pab, abc, bcd, cde, qpa, pab, abc, bcd, rqp, qpa, pab, abc, srq, rqp, qpa, pab}
	case bVR:
		ab, bc, cd, de := u(a, b), u(b, c), u(c, dd), u(dd, e)
		rqp, qpa, pab, abc, bcd, cde := t(r, q, p), t(q, p, a), t(p, a, b), t(a, b, c), t(b, c, dd), t(c, dd, e)
		*d = [16]byte{ab, bc, cd, de, pab, abc, bcd, cde, qpa, ab, bc, cd, rqp, pab, abc, bcd}
	case bLD:
		abc, bcd, cde, def, efg, fgh, ghh := t(b, c, dd), t(c, dd, e), t(dd, e, f), t(e, f, gg), t(f, gg, h), t(gg, h, i), t(h, i, i)
		*d = [16]byte{abc, bcd, cde, def, bcd, cde, def, efg, cde, def, efg, fgh, def, efg, fgh, ghh}
	case bVL:
		ab, bc, cd, de := u(b, c), u(c, dd), u(dd, e), u(e, f)
		abc, bcd, cde, def, efg, fgh := t(b, c, dd), t(c, dd, e), t(dd, e, f), t(e, f, gg), t(f, gg, h), t(gg, h, i)
		*d = [16]byte{ab, bc, cd, de, abc, bcd, cde, def, bc, cd, de, efg, bcd, cde, def, fgh}
	case bHD:
		sr, rq, qp, pa := u(s, r), u(r, q), u(q, p), u(p, a)
		srq, rqp, qpa, pab, abc, bcd := t(s, r, q), t(r, q, p), t(q, p, a), t(p, a, b), t(a, b, c), t(b, c, dd)
		*d = [16]byte{pa, pab, abc, bcd, qp, qpa, pa, pab, rq, rqp, qp, qpa, sr, srq, rq, rqp}
	case bHU:
		pq, qr, rs := u(p, q), u(q, r), u(r, s)
		pqr, qrs, rss, sss := t(p, q, r), t(q, r, s), t(r, s, s), byte(s)
		*d = [16]byte{pq, pqr, qr, qrs, qr, qrs, rs, rss, rs, rss, sss, sss, sss, sss, sss, sss}
	}
}

// sharpTry: so many of the ten modes are tried to the end, the ones with the least difference.
var sharpTry = 2

// sharpLambda: how much squared error a bit is worth, in squares of the quantiser's step.
var sharpLambda = 0.034

// codeB codes the luma of an intra macroblock block by block and keeps that when it is better than what codeMB
// has just made of it. Never in the last column: the pixels above right of it are outside the picture.
func (e *Encoder) codeB(mbx, mby int, key bool, qs *quantSet, sc *scratch) {
	if mbx == e.mbw-1 {
		return
	}
	mi := mby*e.mbw + mbx
	mb := &e.mbs[mi]
	if mb.nz&(1<<24|0xffff) == 0 && !sc.onlyB { // the whole prediction left nothing to write
		return
	}
	lv := (*[400]int16)(e.levels[mi*400 : mi*400+400])
	eob := (*[25]uint8)(e.eobs[mi*25 : mi*25+25])
	yo, st := (mby*e.stride+mbx)*16, e.stride
	lambda := sharpLambda * float64(qs.y1ac) * float64(qs.y1ac) / 256 // per 1/256 bit
	sq := int32(math.Sqrt(lambda*256) * 256 / 64)                     // the same for sums of differences

	var leftNZ, aboveNZ uint32
	if mbx > 0 {
		leftNZ = e.mbs[mi-1].nz
	}
	if mby > 0 {
		aboveNZ = e.mbs[mi-e.mbw].nz
	}
	// what the whole prediction cost
	pr := &e.sh.cost
	whole := math.MaxFloat64
	if !sc.onlyB {
		var l, a uint32
		if mbx > 0 && e.mbs[mi-1].nz>>24&1 != 0 {
			l = 1
		}
		if mby > 0 && e.mbs[mi-e.mbw].nz>>24&1 != 0 {
			a = 1
		}
		n := blockCost(&pr[planeY2], l+a, 0, lv[24*16:], int(eob[24]))
		for i := 0; i < 16; i++ {
			n += blockCost(&pr[planeY1WithY2], ctxNZ(mb.nz, leftNZ, aboveNZ, i), 1, lv[i*16:], int(eob[i]))
		}
		sse := sse16(e.srcY, e.recY, yo, st)
		whole = float64(sse) + lambda*float64(n+300)
	}
	var had [256]byte
	copy16x16(had[:], 0, 16, e.recY, yo, st)

	// the pixels above right of the macroblock serve all four blocks of its last column
	var right [4]int32
	for i := range right {
		right[i] = 127
		if mby > 0 {
			right[i] = int32(e.recY[yo-st+16+i])
		}
	}
	total := lambda * 350
	var newLv [256]int16
	var newEob [16]uint8
	var preds [nBModes][16]byte
	nz := mb.nz &^ (1<<24 | 0xffff)
	mb.bpred = true
	for i := 0; i < 16; i++ {
		bx, by := (i&3)*4, (i>>2)*4
		o := yo + by*st + bx
		var g edge4
		haveL, haveA := mbx > 0 || bx > 0, mby > 0 || by > 0
		for j := 0; j < 4; j++ {
			g[3-j], g[5+j], g[9+j] = 129, 127, 127
			if haveL {
				g[3-j] = int32(e.recY[o+j*st-1])
			}
			if haveA {
				g[5+j] = int32(e.recY[o-st+j])
				if bx == 12 {
					g[9+j] = right[j]
				} else {
					g[9+j] = int32(e.recY[o-st+4+j])
				}
			}
		}
		switch {
		case !haveA:
			g[4] = 127
		case !haveL:
			g[4] = 129
		default:
			g[4] = int32(e.recY[o-st-1])
		}
		var src [16]byte
		for j := 0; j < 4; j++ {
			*(*[4]byte)(src[j*4:]) = *(*[4]byte)(e.srcY[o+j*st:])
		}
		costs := &bModeCost
		if key {
			a, l := e.ctxB(mi, mbx, mby, i)
			costs = &kfBModeCost[a][l]
		}
		var near [nBModes]int32
		for m := uint8(0); m < nBModes; m++ {
			pred4(m, &g, &preds[m])
		}
		sadModes(&src, &preds, &near)
		for m := range near {
			near[m] = near[m]*64 + costs[m]*sq/256
		}
		ctx := ctxNZ(nz, leftNZ, aboveNZ, i)
		best := math.MaxFloat64
		var bestLv [16]int16
		var bestDq [16]int32
		bestEob, bestM := 0, uint8(0)
		for try := 0; try < sharpTry; try++ {
			m := 0
			for k := range near {
				if near[k] < near[m] {
					m = k
				}
			}
			if near[m] == math.MaxInt32 {
				break
			}
			near[m] = math.MaxInt32
			var res, c, dq [16]int32
			var l [16]int16
			for k, v := range preds[m] {
				res[k] = int32(src[k]) - int32(v)
			}
			fdct4(&res, &c)
			n, bitsN, dist := quantB(&c, qs, &pr[planeY1SansY2], ctx, lambda, &l, &dq)
			if j := dist + lambda*float64(bitsN+costs[m]); j < best {
				best, bestLv, bestDq, bestEob, bestM = j, l, dq, n, uint8(m)
			}
			if bestEob == 0 && try == 0 && dist < float64(qs.y1ac) {
				break // nothing to write and hardly any error: no other mode does better
			}
		}
		total += best
		if total >= whole {
			copy16x16(e.recY, yo, st, had[:], 0, 16)
			mb.bpred = false
			return
		}
		mb.bm[i] = bestM
		*(*[16]int16)(newLv[i*16:]) = bestLv
		newEob[i] = uint8(bestEob)
		if bestEob != 0 {
			nz |= 1 << uint(i)
			idctAdd(&bestDq, preds[bestM][:], 0, 4, e.recY, o, st)
		} else {
			for j := 0; j < 4; j++ {
				copy(e.recY[o+j*st:o+j*st+4], preds[bestM][j*4:])
			}
		}
	}
	copy(lv[:256], newLv[:])
	copy(eob[:16], newEob[:])
	mb.nz = nz
}

// ctxNZ: how many of the two neighbours of luma block i have coefficients.
func ctxNZ(nz, leftNZ, aboveNZ uint32, i int) uint32 {
	var l, a uint32
	if i&3 != 0 {
		l = nz >> uint(i-1) & 1
	} else {
		l = leftNZ >> uint(i+3) & 1
	}
	if i >= 4 {
		a = nz >> uint(i-4) & 1
	} else {
		a = aboveNZ >> uint(i+12) & 1
	}
	return l + a
}

// quantB quantises a block with its own DC. It rounds, then takes back what costs more than it repairs, from
// the last coefficient on. dist is the squared error in pixels.
func quantB(c *[16]int32, qs *quantSet, pr *[nBand][nContext][nProb]uint8, ctx uint32, lambda float64, lv *[16]int16, dq *[16]int32) (eob int, cost int32, dist float64) {
	var gain [16]int32 // squared error that the level takes away, in scan order
	var rest int32     // squared error left
	q, iq := qs.y1dc, qs.iy1dc
	for n := 0; n < 16; n++ {
		z := zigzag[n]
		v := c[z]
		l := quantize(v, iq, q*56>>7)
		d := v - l*q
		lv[n], dq[z] = int16(l), l*q
		rest += d * d
		if l != 0 {
			gain[n] = v*v - d*d
			eob = n + 1
		}
		q, iq = qs.y1ac, qs.iy1ac
	}
	cost = blockCost(pr, ctx, 0, lv[:], eob)
	for k := eob; k > 0; {
		k-- // without the level at k and the zeros before it
		less := gain[k]
		for k > 0 && lv[k-1] == 0 {
			k--
		}
		c2 := blockCost(pr, ctx, 0, lv[:], k)
		if float64(less)/4 > lambda*float64(cost-c2) {
			break
		}
		for n := k; n < eob; n++ {
			lv[n], dq[zigzag[n]] = 0, 0
		}
		rest += less
		eob, cost = k, c2
	}
	return eob, cost, float64(rest) / 4
}

// blockCost: what putBlock writes for a block, in 1/256 bit.
func blockCost(prob *[nBand][nContext][nProb]uint8, ctx uint32, first int, lv []int16, eob int) int32 {
	lv = lv[:16]
	last := eob - 1
	n := first
	p := &prob[bands[n]][ctx]
	if last < first {
		return bitCost[p[0]]
	}
	c := bitCost[256-int(p[0])]
	for {
		v := int32(lv[n])
		n++
		if v == 0 {
			c += bitCost[p[1]]
			p = &prob[bands[n]][0]
			continue
		}
		c += bitCost[256-int(p[1])]
		a := iabs(v)
		if a == 1 {
			c += bitCost[p[2]] + 256
			p = &prob[bands[n]][1]
		} else {
			c += bitCost[256-int(p[2])] + 256
			switch {
			case a <= 4:
				c += bitCost[p[3]]
				if a == 2 {
					c += bitCost[p[4]]
				} else {
					c += bitCost[256-int(p[4])] + costOf(p[5], a == 4)
				}
			case a <= 10:
				c += bitCost[256-int(p[3])] + bitCost[p[6]] + costOf(p[7], a > 6) + 256
				if a > 6 {
					c += 256
				}
			default:
				cat := bits.Len32(uint32(a-3)) - 4
				if cat > 3 {
					cat = 3
				}
				c += bitCost[256-int(p[3])] + bitCost[256-int(p[6])] + costOf(p[8], cat >= 2) + costOf(p[9+cat>>1], cat&1 != 0) + int32(len(cat3456[cat]))*230
			}
			p = &prob[bands[n]][2]
		}
		if n == 16 {
			return c
		}
		if n-1 == last {
			return c + bitCost[p[0]]
		}
		c += bitCost[256-int(p[0])]
	}
}

// countBlock is putBlock without writing.
func (t *tokCounts) countBlock(plane int, ctx uint32, first int, lv []int16, eob int, extra *int64) {
	lv = lv[:16]
	pl := &t[plane]
	last := eob - 1
	n := first
	p := &pl[bands[n]][ctx]
	if last < first {
		p[0][0]++
		return
	}
	p[0][1]++
	one := func(p *[nProb][2]uint32, i int, bit bool) {
		if bit {
			p[i][1]++
		} else {
			p[i][0]++
		}
	}
	for {
		v := int32(lv[n])
		n++
		if v == 0 {
			p[1][0]++
			p = &pl[bands[n]][0]
			continue
		}
		p[1][1]++
		*extra++
		a := iabs(v)
		if a == 1 {
			p[2][0]++
			p = &pl[bands[n]][1]
		} else {
			p[2][1]++
			switch {
			case a <= 4:
				p[3][0]++
				one(p, 4, a > 2)
				if a > 2 {
					one(p, 5, a == 4)
				}
			case a <= 10:
				p[3][1]++
				p[6][0]++
				one(p, 7, a > 6)
				*extra++
				if a > 6 {
					*extra++
				}
			default:
				p[3][1]++
				p[6][1]++
				cat := min(bits.Len32(uint32(a-3))-4, 3)
				one(p, 8, cat >= 2)
				one(p, 9+cat>>1, cat&1 != 0)
				*extra += int64(len(cat3456[cat]))
			}
			p = &pl[bands[n]][2]
		}
		if n == 16 {
			return
		}
		if n-1 == last {
			p[0][0]++
			return
		}
		p[0][1]++
	}
}

// y2Contexts: a macroblock coded block by block has no Y2 and passes on what it found.
func (e *Encoder) y2Contexts() {
	s := e.sh
	for mi := range e.mbs {
		mb := &e.mbs[mi]
		if !mb.bpred {
			s.y2L[mi] = mb.nz>>24&1 != 0
			s.y2A[mi] = s.y2L[mi]
			continue
		}
		s.y2L[mi] = mi%e.mbw > 0 && s.y2L[mi-1]
		s.y2A[mi] = mi >= e.mbw && s.y2A[mi-e.mbw]
	}
}

// neighbours: the coefficient contexts of macroblock mi.
func (e *Encoder) neighbours(mi, x, r int) (left, above uint32) {
	blocks := e.sh != nil && !e.sh.plain
	if x > 0 {
		left = e.mbs[mi-1].nz
		if blocks {
			left = left&^(1<<24) | b2u(e.sh.y2L[mi-1])<<24
		}
	}
	if r > 0 {
		above = e.mbs[mi-e.mbw].nz
		if blocks {
			above = above&^(1<<24) | b2u(e.sh.y2A[mi-e.mbw])<<24
		}
	}
	return left, above
}

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// countMB counts a macroblock's tokens.
func (e *Encoder) countMB(t *tokCounts, extra *int64, mi int, left, above uint32) {
	mb := &e.mbs[mi]
	lv := e.levels[mi*400 : mi*400+400]
	eob := e.eobs[mi*25 : mi*25+25]
	plane, first := planeY1SansY2, 0
	if !mb.bpred {
		t.countBlock(planeY2, left>>24&1+above>>24&1, 0, lv[24*16:], int(eob[24]), extra)
		plane, first = planeY1WithY2, 1
	}
	for i := 0; i < 16; i++ {
		t.countBlock(plane, ctxNZ(mb.nz, left, above, i), first, lv[i*16:], int(eob[i]), extra)
	}
	for i := 16; i < 24; i++ {
		t.countBlock(planeUV, ctxUV(mb.nz, left, above, i), 0, lv[i*16:], int(eob[i]), extra)
	}
}

func ctxUV(nz, left, above uint32, i int) uint32 {
	var l, a uint32
	if i&1 != 0 {
		l = nz >> uint(i-1) & 1
	} else {
		l = left >> uint(i+1) & 1
	}
	if i&2 != 0 {
		a = nz >> uint(i-2) & 1
	} else {
		a = above >> uint(i+2) & 1
	}
	return l + a
}

// chooseProbs counts the picture's tokens and sets the probabilities it is written with.
func (e *Encoder) chooseProbs() {
	s := e.sh
	e.y2Contexts()
	e.rowsBy(func(g, r int) {
		for x := 0; x < e.mbw; x++ {
			mi := r*e.mbw + x
			if e.mbs[mi].nz != 0 {
				l, a := e.neighbours(mi, x, r)
				e.countMB(&s.counts[g], &s.extra[g], mi, l, a)
			}
		}
	})
	for g := 1; g < len(s.counts); g++ {
		s.counts[0].add(&s.counts[g])
		s.counts[g] = tokCounts{}
	}
	s.counts[0].best(&s.probs)
	s.counts[0] = tokCounts{}
	s.extra = [8]int64{}
	s.cost = s.probs
}

func (t *tokCounts) add(o *tokCounts) {
	for i := range t {
		for j := range t[i] {
			for k := range t[i][j] {
				for l := range t[i][j][k] {
					t[i][j][k][l][0] += o[i][j][k][l][0]
					t[i][j][k][l][1] += o[i][j][k][l][1]
				}
			}
		}
	}
}

// best: each probability that saves more than telling it costs. It returns the size of all in bits.
func (t *tokCounts) best(p *tokProbs) float64 {
	sum := 0.0
	*p = defaultTokenProb
	for i := range t {
		for j := range t[i] {
			for k := range t[i][j] {
				for l := range t[i][j][k] {
					n0, n1 := int64(t[i][j][k][l][0]), int64(t[i][j][k][l][1])
					if n0+n1 == 0 {
						continue
					}
					was := defaultTokenProb[i][j][k][l]
					now := uint8(max(1, min(255, (n0*256+(n0+n1)/2)/(n0+n1))))
					cost := func(p uint8) int64 { return n0*int64(bitCost[p]) + n1*int64(bitCost[256-int(p)]) }
					u := tokenProbUpdateProb[i][j][k][l]
					tell := int64(8*256 + costOf(u, true) - costOf(u, false))
					if cost(now)+tell < cost(was) {
						p[i][j][k][l] = now
						sum += float64(cost(now) + tell)
					} else {
						sum += float64(cost(was))
					}
				}
			}
		}
	}
	return sum / 256
}

// rowsBy is rowsPar with the worker's number.
func (e *Encoder) rowsBy(fn func(g, row int)) {
	n := min(e.workers, e.mbh)
	e.par(n, func(g int) {
		for r := g; r < e.mbh; r += max(n, 1) {
			fn(g, r)
		}
	})
}

// wave calls fn for the macroblocks pick names, each after its neighbours to the left, above and above right.
func (e *Encoder) wave(rows func(r int) bool, fn func(x, r int, sc *scratch)) {
	n := min(e.workers, e.mbh)
	if n <= 1 {
		var sc scratch
		for r := 0; r < e.mbh; r++ {
			if rows(r) {
				for x := 0; x < e.mbw; x++ {
					fn(x, r, &sc)
				}
			}
		}
		return
	}
	done := make([]atomic.Int32, e.mbh)
	var next atomic.Int32
	var wg sync.WaitGroup
	wg.Add(n)
	for g := 0; g < n; g++ {
		go func() {
			defer wg.Done()
			var sc scratch
			for {
				r := int(next.Add(1)) - 1
				if r >= e.mbh {
					return
				}
				if !rows(r) {
					if r > 0 { // whoever waits for this row waits for the one above it
						for done[r-1].Load() < int32(e.mbw) {
							runtime.Gosched()
						}
					}
					done[r].Store(int32(e.mbw))
					continue
				}
				for x := 0; x < e.mbw; x++ {
					if r > 0 {
						for need := int32(min(x+2, e.mbw)); done[r-1].Load() < need; {
							runtime.Gosched()
						}
					}
					fn(x, r, &sc)
					done[r].Store(int32(x + 1))
				}
			}
		}()
	}
	wg.Wait()
}

// segProb: the probability of the first of the two segments.
func (e *Encoder) segProb() uint8 { return e.sh.segP }
