// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright (c) 2010, 2011, Google Inc. All rights reserved.
// Portions Copyright (c) 2011 IETF Trust and the persons identified as authors of the code. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause AND BSD-2-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

// A film on the screen (with SetMotion). Where a macroblock changes picture after picture and no scroll explains
// it, it is part of a film, and there
//   - each macroblock gets a vector of its own, in whole pixels, by a small search around what its neighbours
//     and the last picture had: so most of the film is the last picture moved, and little is left to code;
//   - the quantiser is the film's own (a segment of the format), so that a film takes the line that is left over
//     and what is beside it stays as sharp as without the film;
//   - nothing is refined while it plays: the next picture replaces it. When it stops it is refined like all else.
//
// A wrong guess costs bytes or sharpness for a moment, never a wrong picture.

type vec struct{ y, x int16 } // where the macroblock was, in pixels from here

type film struct {
	heat   []uint8 // how steadily the macroblock changes
	near   []bool  // in this picture it is near enough as it is
	lastMV []vec   // its vector in the last picture of the film
	kFilm  float64 // bits * qstep per unit of SAD
	filmQ  int     // of the last picture; 0: none
	calm   int     // pictures since a film last moved
	segs   [4]uint8
	segP   [3]uint8
}

const (
	heatFilm = 4 // changed in so many more pictures than not: a film
	// nearQ: a macroblock whose brightness differs by less than so many of the quantiser's steps, summed over its
	// pixels, is left as the vector gave it. Costs 0.3 dB, saves a tenth of the time.
	nearQ     = 12
	filmApart = 12 // differs by so much a pixel on the whole
	filmCalm  = 3  // so many pictures without a change and the film has stopped
	heatMost  = 12 // so a short pause of the film does not end it
	reach     = 48 // the longest vector of a film, in lines and columns
	// filmScroll: the longest scroll beside a film. The format writes no difference of 256 pixels or more.
	filmScroll = 255 - reach
	filmBest   = 30 // the finest quantiser index of a film: finer is bytes and time nobody sees
	// filmLine: so much of a picture's bits at most when a film plays: the line stays free for the next one
	filmLine = 0.8
	// filmBears: a film is no finer than this while there is a mosaic beside it that can use the bits, up to
	// mosaicMost of them
	filmBears, mosaicMost = 60, 0.6
	// what the rest of the screen gets of them, at least and at most
	restLeast, restMost = 0.12, 0.6
)

func (m *mover) playing(mi int) bool { return m.heat[mi] >= heatFilm }

// Playing: the last picture held a film. The next one is then worth waiting for.
func (e *Encoder) Playing() bool { return e.mv != nil && e.mv.filmQ > 0 }

// keepRef keeps the previous reconstruction's lines a to b, before anything of this picture is written over them.
func (e *Encoder) keepRef(a, b int) {
	m := e.mv
	a, b = a&^1, min((b+1)&^1, e.mbh*16)
	if a >= m.refA && b <= m.refB {
		return
	}
	m.refA, m.refB = a, b
	copy(m.refY[a*e.stride:b*e.stride], e.recY[a*e.stride:b*e.stride])
	copy(m.refU[a/2*e.cstride:b/2*e.cstride], e.recU[a/2*e.cstride:b/2*e.cstride])
	copy(m.refV[a/2*e.cstride:b/2*e.cstride], e.recV[a/2*e.cstride:b/2*e.cstride])
}

// filmLines: the lines a film's vectors can read, 0, 0 when none plays. Before this picture's heat is counted.
func (e *Encoder) filmLines() (int, int) {
	m := e.mv
	first, last := -1, -1
	for r := 0; r < e.mbh; r++ {
		if !m.stale[r] {
			continue
		}
		for _, h := range m.heat[r*e.mbw : (r+1)*e.mbw] {
			if h >= heatFilm-1 {
				if first < 0 {
					first = r
				}
				last = r
				break
			}
		}
	}
	if first < 0 {
		return 0, 0
	}
	return max(0, first*16-reach-8), min(e.mbh*16, last*16+16+reach+8)
}

// findFilm counts the heat and marks the changed macroblocks that belong to a film.
func (e *Encoder) findFilm() bool {
	m := e.mv
	any := false
	if m.calm++; m.calm == filmCalm+1 && m.filmQ > 0 { // it stopped: what it left is made sharp at once
		clear(m.heat)
		m.filmQ = 0
	}
	for i := range e.mbs {
		mb := &e.mbs[i]
		h := m.heat[i]
		switch {
		case m.moved[i]:
			h = 0 // a scroll went over it
		case mb.sel == selChanged:
			// The strip a scroll brings in is new in every picture too: while something scrolls no film begins,
			// one that played goes on.
			if h < heatMost && (m.dy == 0 || h >= heatFilm) {
				h++
			}
		case h > 0:
			h--
		}
		m.heat[i] = h
		if h >= heatFilm && mb.sel == selChanged && !m.moved[i] {
			mb.sel = selFilm
			any = true
		}
	}
	if any {
		m.calm = 0
	}
	return any
}

// filmRow: the vectors of a row's macroblocks. The reconstruction becomes the moved one, as with a scroll. It
// reads nothing of other rows of this picture: the result does not depend on how the rows are shared out.
func (e *Encoder) filmRow(r int) (sum uint64, n int) {
	m := e.mv
	var left vec
	still := uint32(nearQ * qstep(max(m.filmQ, filmBest)))
	for x := 0; x < e.mbw; x++ {
		mi := r*e.mbw + x
		mb := &e.mbs[mi]
		if mb.sel != selFilm {
			left = vec{}
			m.lastMV[mi] = vec{}
			continue
		}
		yo := (r*e.stride + x) * 16
		v, best := e.search(r, x, yo, left)
		left = v
		m.lastMV[mi] = v // rows beside this one may see it or not: they do not look (search)
		if v != (vec{}) {
			m.mvs[mi] = v
			e.compensate(r, x, v)
		}
		mb.sad = best
		if best < still && e.colourNear(r, x) {
			// What is left is less than the quantiser would keep: nothing to code. The next picture sees to it.
			mb.sad, m.near[mi] = 0, true
			n++
			continue
		}
		m.near[mi] = false
		e.choose(mb, yo)
		sum += uint64(mb.sad)
		n++
	}
	return
}

// search: a good vector for the macroblock at r, x. Zero, its own last one and its left neighbour's are tried,
// then steps of 8, 4, 2 and 1 around the best. A vector must be clearly better than none.
func (e *Encoder) search(r, x, yo int, left vec) (vec, uint32) {
	m := e.mv
	y0, y1 := max(-reach, m.refA-r*16), min(reach, m.refB-16-r*16)
	x0, x1 := max(-reach, -x*16), min(reach, (e.mbw-1-x)*16)
	const (
		moveCost = 96 // SAD units a vector must win
	)
	good := uint32(max(384, 16*int(qstep(m.filmQ)))) // so little is mostly quantised away
	zero := sadAt(e.srcY, yo, e.stride, m.refY, yo, e.stride)
	if zero <= good || y1 < y0 {
		return vec{}, zero
	}
	var at vec
	best := zero - min(zero, moveCost)
	try := func(v vec) bool {
		if int(v.y) < y0 || int(v.y) > y1 || int(v.x) < x0 || int(v.x) > x1 {
			return false
		}
		if s := sadAt(e.srcY, yo, e.stride, m.refY, yo+int(v.y)*e.stride+int(v.x), e.stride); s < best {
			best, at = s, v
			return true
		}
		return false
	}
	own := m.lastMV[r*e.mbw+x]
	if left != (vec{}) {
		try(left)
	}
	if own != (vec{}) && own != left {
		try(own)
	}
	step := int16(8)
	if at != (vec{}) && best < zero/2 {
		step = 1 // known already
	}
	for ; step > 0 && best > good; step >>= 1 {
		for turn := 0; turn < 3; turn++ {
			c := at
			if !try(vec{c.y - step, c.x}) {
				try(vec{c.y + step, c.x})
			}
			if !try(vec{at.y, c.x - step}) {
				try(vec{at.y, c.x + step})
			}
			if at == c || step == 1 {
				break
			}
		}
	}
	if at == (vec{}) {
		return at, zero
	}
	return at, best
}

// colourNear: the colour is within two of what the decoder has, on the whole.
func (e *Encoder) colourNear(r, x int) bool {
	co := (r*e.cstride + x) * 8
	if fastMB {
		_, _, _, _ = e.srcU[co+7*e.cstride+7], e.recU[co+7*e.cstride+7], e.srcV[co+7*e.cstride+7], e.recV[co+7*e.cstride+7]
		return sad8x2(&e.srcU[co], &e.recU[co], e.cstride)+sad8x2(&e.srcV[co], &e.recV[co], e.cstride) < 256
	}
	return sad8(e.srcU, e.recU, co, e.cstride)+sad8(e.srcV, e.recV, co, e.cstride) < 256
}

func sad8(a, b []byte, o, stride int) (s uint32) {
	for j := 0; j < 8; j++ {
		s += sad(a[o+j*stride:][:8], b[o+j*stride:][:8])
	}
	return
}

// compensate writes the macroblock at r, x as it was at v in the previous picture. Colour has half the lines and
// columns: an odd vector lands between two, and the format says how that is filled in.
func (e *Encoder) compensate(r, x int, v vec) {
	m := e.mv
	yo := (r*e.stride + x) * 16
	copy16x16(e.recY, yo, e.stride, m.refY, yo+int(v.y)*e.stride+int(v.x), e.stride)
	co := (r*e.cstride + x) * 8
	cy, cx := r*8+int(v.y)>>1, x*8+int(v.x)>>1
	for pl := 0; pl < 2; pl++ {
		rec, ref := e.recU, m.refU
		if pl == 1 {
			rec, ref = e.recV, m.refV
		}
		if v.y&1 == 0 && v.x&1 == 0 {
			copy8x8(rec, co, e.cstride, ref, cy*e.cstride+cx, e.cstride)
			continue
		}
		e.between(rec, co, ref, cy, cx, v.y&1 != 0, v.x&1 != 0)
	}
}

// between: 8x8 of colour half a line lower and/or half a column to the right of cy, cx; first across, then down
// (RFC 6386, 18.3). Outside the picture its edge is repeated.
func (e *Encoder) between(rec []byte, co int, ref []byte, cy, cx int, down, across bool) {
	W, H := e.cstride, e.mbh*8
	if fastMB && cx >= 2 && cx+11 <= W && cy >= 2 && cy+11 <= H {
		o := cy*W + cx
		_, _ = rec[co+7*W+7], ref[o+10*W+10]
		switch {
		case !down:
			tap6(&rec[co], W, &ref[o-2], W, 1, 8)
		case !across:
			tap6(&rec[co], W, &ref[o-2*W], W, W, 8)
		default:
			var t [13 * 8]byte
			tap6(&t[0], 8, &ref[o-2*W-2], W, 1, 13)
			tap6(&rec[co], W, &t[0], 8, 8, 8)
		}
		return
	}
	var t [13][13]byte // lines cy-2 to cy+10, columns cx-2 to cx+10
	inside := cx >= 2 && cx+11 <= W
	for j := range t {
		if !down && (j < 2 || j >= 10) {
			continue
		}
		o := min(max(cy+j-2, 0), H-1) * W
		if inside {
			t[j] = *(*[13]byte)(ref[o+cx-2:])
			continue
		}
		for i := range t[j] {
			t[j][i] = ref[o+min(max(cx+i-2, 0), W-1)]
		}
	}
	six := func(a, b, c, d, f, g byte) byte {
		return clip8((3*(int32(a)+int32(g)) - 16*(int32(b)+int32(f)) + 77*(int32(c)+int32(d)) + 64) >> 7)
	}
	if across {
		for j := range t {
			if !down && (j < 2 || j >= 10) {
				continue
			}
			p := t[j]
			for i := 0; i < 8; i++ {
				t[j][i+2] = six(p[i], p[i+1], p[i+2], p[i+3], p[i+4], p[i+5])
			}
		}
	}
	for j := 0; j < 8; j++ {
		d := rec[co+j*W:][:8]
		if !down {
			copy(d, t[j+2][2:10])
			continue
		}
		for i := range d {
			d[i] = six(t[j][i+2], t[j+1][i+2], t[j+2][i+2], t[j+3][i+2], t[j+4][i+2], t[j+5][i+2])
		}
	}
}

// apart: the last picture says next to nothing about this one, with any vector: a cut, or new pages one after the
// other. Then it is coded as if there were no film, and when nothing follows it is refined at once. A film that goes
// on is one again with the next picture.
func (e *Encoder) apart(sumFilm float64, n int) bool {
	if sumFilm < float64(n)*256*filmApart {
		return false
	}
	m := e.mv
	for i := range e.mbs {
		m.heat[i] = min(m.heat[i], heatFilm-1)
		if mb := &e.mbs[i]; mb.sel == selFilm {
			mb.sel, m.near[i] = selChanged, false
		}
	}
	m.filmQ = 0
	return true
}

// planFilm shares the picture's bits: first what changed beside the film, as fine as without a film but never
// more than restMost; then a little to make what is still coarse there finer; the film has the rest. Returns how
// many macroblocks are refined.
func (e *Encoder) planFilm(qOf *[5]uint8, avail, sumSAD, sumFilm float64) (nRef int) {
	m := e.mv
	if m.kFilm == 0 {
		m.kFilm = 1.5
	}
	q, used := moveQ, 0.0
	if numer := e.kInter * sumSAD; numer > 0 {
		used = min(numer/qstep(moveQ), avail*restMost)
		q = max(moveQ, qForStep(numer/used))
	}
	fine, sharpQ := 0, 0
	if e.sh != nil && e.mosaicLeft() { // sharp in one go; everything else as below, for less processor time
		// the film has what makes it bearable, the mosaic the rest: for some seconds
		share := max(restLeast, 0.3-used/avail, mosaicShare, min(mosaicMost, filmLine-(used+m.kFilm*sumFilm/qstep(filmBears))/avail))
		bits := max(avail*share, e.sh.owed)
		if nRef, sharpQ = e.sharpen(bits, true); nRef > 0 {
			used += bits
			e.sh.owed = 0
		}
	}
	for i := restQ + 1; i < len(e.hist); i++ {
		fine += e.hist[i]
	}
	if fine > 0 && nRef == 0 {
		each := e.kRef / qstep(restQ)
		k := int(avail * max(restLeast, 0.3-used/avail) / each)
		n, i := len(e.mbs), e.refCursor
		for seen := 0; seen < n && nRef < k; seen++ {
			if mb := &e.mbs[i]; mb.sel == selNone && int(e.mbQ[i]) > restQ && !m.playing(i) {
				mb.sel = selRefine
				nRef++
			}
			if i++; i == n {
				i = 0
			}
		}
		e.refCursor = i
		used += float64(nRef) * each
	}
	f := qForStep(m.kFilm * sumFilm / max(avail*filmLine-used, avail*0.25))
	if m.filmQ > 0 && f < m.filmQ { // finer only in steps, so that it does not breathe
		f = max(f, m.filmQ-6)
	}
	f = max(f, filmBest, q)
	qOf[selNone], qOf[selChanged], qOf[selRefine], qOf[selFilm] = uint8(q), uint8(q), restQ, uint8(f)
	if sharpQ > 0 {
		qOf[selRefine] = uint8(sharpQ)
	}
	e.segments(qOf)
	return
}

// segments: this picture has a quantiser for each kind of macroblock (segOf).
func (e *Encoder) segments(qOf *[5]uint8) {
	m := e.mv
	m.segs = [4]uint8{qOf[selChanged], qOf[selFilm], qOf[selRefine], qOf[selChanged]}
	e.segQ = &m.segs
	var c [3]int
	for i := range e.mbs {
		c[segOf(e.mbs[i].sel)]++
	}
	m.segP = [3]uint8{clampProb(c[0]+c[1], len(e.mbs)), clampProb(c[0], c[0]+c[1]), 255}
}

func (e *Encoder) filmDone(qOf *[5]uint8, sumFilm float64) {
	m := e.mv
	m.filmQ = int(qOf[selFilm])
	if sumFilm > 0 && e.catBytes[selFilm] > 0 {
		m.kFilm = mix(m.kFilm, float64(e.catBytes[selFilm]*8)*qstep(m.filmQ)/sumFilm)
	}
}

// segOf: 0 what is not a film, 1 the film, 2 what is refined.
func segOf(sel uint8) int {
	switch sel {
	case selFilm:
		return 1
	case selRefine:
		return 2
	}
	return 0
}

// writeSegments: the header's part on segments (RFC 6386, 9.3). Everything is written anew in each picture that
// has them, so nothing has to be remembered.
func (e *Encoder) writeSegments(b *boolEnc) {
	if e.segQ == nil {
		b.lit(0, 1)
		return
	}
	b.lit(1, 1) // on
	b.lit(1, 1) // every macroblock says its segment
	b.lit(1, 1) // the segments' values follow
	b.lit(1, 1) // as they are, not as differences
	for _, q := range e.segQ {
		b.lit(1, 1)
		b.lit(uint32(q), 7)
		b.lit(0, 1)
	}
	b.lit(0, 4) // no filter levels
	for _, p := range e.mv.segP {
		b.lit(1, 1)
		b.lit(uint32(p), 8)
	}
}

func (e *Encoder) putSegment(b *boolEnc, sel uint8) {
	s, p := segOf(sel), &e.mv.segP
	b.put(p[0], s >= 2)
	if s < 2 {
		b.put(p[1], s == 1)
	} else {
		b.put(p[2], s == 3)
	}
}
