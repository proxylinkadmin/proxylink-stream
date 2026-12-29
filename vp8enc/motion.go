// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// Portions Copyright (c) 2010, 2011, Google Inc. All rights reserved.
// Portions Copyright (c) 2011 IETF Trust and the persons identified as authors of the code. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-only AND BSD-3-Clause AND BSD-2-Clause
//
// Which portions, and from where: NOTICE. The license texts are in THIRD_PARTY_NOTICES.

package vp8enc

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// The scroll as motion (SetMotion). A page that scrolls is the old picture moved up or down by some lines
// plus one new strip. Each picture gets at most ONE vector, vertical, in whole pixels, found by comparing
// hashes of lines, never by searching. A macroblock then either stands (ZEROMV), has moved by the vector,
// or is coded intra where neither says anything about it (the new strip).
//
// A wrong vector costs bytes, never a wrong picture: the reconstruction is made from what is written.
//
// With motion on the encoder also
//   - gives nothing for a picture that did not change once it is sharp, except for a sign of life
//     (signs), so that the server can still read the line;
//   - counts the budget by the clock and not by pictures, because the pictures that did not change no
//     longer come;
//   - has no intra refresh band: a loss is repaired by a resent packet or a key frame, as with H.264.

const (
	// strips: each line is hashed in so many pieces side by side. The scroll of a pane is found when the
	// pane holds at least one whole piece (two pieces' width always does).
	strips = 16
	// maxShift: the largest vector the format can write from a standing start, in lines.
	maxShift = 255
	// minVotes: so many pieces of lines must agree on the vector.
	minVotes = 32
	// restQ: a picture that stands still is refined down to this quantiser index, then it rests.
	restQ = 16
	// moveQ: the finest quantiser index for what changes. Its step is that of H.264's quantiser 32, which the
	// sharp scroll uses there. What is left is done when the picture stands.
	moveQ = 24
	// signs: a resting picture is sent again (some hundred bytes, "nothing changed") so many times a second. The
	// server reads the line from these packets: with 8 one lost packet is over a tenth of a second's, which it
	// takes for a full line, and it lowers the rate of a screen that only stands still.
	signs = 15
	// maxPictureMs: one inter picture may take this much of the line's time.
	maxPictureMs = 100
)

type lineAt struct {
	h   uint64
	y   int32 // -1: more than one line has this hash
	gen uint32
}

type mover struct {
	// The source of the last picture that was CODED (the source planes hold the newest one, which may
	// have been dropped). Lines of macroblocks not marked stale are equal in both.
	oldY, oldU, oldV []byte
	stale            []bool
	hashOld, hashNew [strips][]uint64
	tab              []lineAt
	gen              uint32
	votes            [2*maxShift + 1]int32

	restEvery time.Duration // the time between two signs of life

	refY, refU, refV []byte // the previous reconstruction, only the lines that can be read
	dy               int    // this picture's vector: line y was at y+dy. 0: none
	moved            []bool
	refA, refB       int   // the lines the three hold
	mvs              []vec // every macroblock's vector in this picture
	film

	at      time.Time // when the picture in hand was taken
	changed bool      // it differed from the one before
	lastIn  time.Time // the last picture that went in
	lastOut time.Time // the last picture that came out

	logf func(string, ...any)
	sec  second
	Motion
}

// Motion is what the last coded picture did.
type Motion struct {
	DY    int // the vector in lines, 0: none
	Moved int // macroblocks with the vector
	Coded int // macroblocks with new coefficients
	Intra int // of these, the ones coded without the previous picture
	Total int
}

// second: what the log line says of one second.
type second struct {
	from                                 time.Time
	pictures, vectors, dropped           int
	minDY, maxDY, moved, coded, mbs, qms int
	qMax, bytes, keys                    int
	ms, msMax                            float64
}

// SetMotion switches the scroll vector on. Before the first picture only. logf may be nil: it gets one
// line for each second in which the screen changed.
func (e *Encoder) SetMotion(logf func(string, ...any)) {
	if e.started {
		return
	}
	// The pictures come at the pace of cfg.FPS: half a turn less, so that the turn nearest to the time is taken
	// and one that comes a little early is not passed over.
	m := &mover{logf: logf, restEvery: time.Second/signs - time.Second/time.Duration(2*e.cfg.FPS)}
	m.oldY, m.oldU, m.oldV = make([]byte, len(e.srcY)), make([]byte, len(e.srcU)), make([]byte, len(e.srcV))
	m.refY, m.refU, m.refV = make([]byte, len(e.recY)), make([]byte, len(e.recU)), make([]byte, len(e.recV))
	for s := range m.hashOld {
		m.hashOld[s], m.hashNew[s] = make([]uint64, e.mbh*16), make([]uint64, e.mbh*16)
	}
	m.stale, m.moved = make([]bool, e.mbh), make([]bool, len(e.mbs))
	m.mvs, m.heat, m.lastMV = make([]vec, len(e.mbs)), make([]uint8, len(e.mbs)), make([]vec, len(e.mbs))
	m.near = make([]bool, len(e.mbs))
	m.tab = make([]lineAt, 1<<13)
	e.mv = m
}

// Paced: with the scroll as motion the pictures a second follow what the PC can afford (streamer/move.go).
func (e *Encoder) Paced() bool { return e.mv != nil }

// LastMotion is what the last picture that came out did. Zero without SetMotion.
func (e *Encoder) LastMotion() Motion {
	if e.mv == nil {
		return Motion{}
	}
	return e.mv.Motion
}

func rowHash(p []byte) uint64 {
	h := uint64(1469598103934665603)
	for len(p) >= 8 {
		h = (h ^ binary.LittleEndian.Uint64(p)) * 0x9E3779B97F4A7C15
		h ^= h >> 29
		p = p[8:]
	}
	return h
}

// hashLines: the new source's lines, only where it differs from the old.
func (e *Encoder) hashLines() {
	m := e.mv
	w := e.stride / strips &^ 7
	e.rowsPar(func(r int) {
		if !m.stale[r] {
			return
		}
		for y := r * 16; y < r*16+16; y++ {
			for s := 0; s < strips; s++ {
				o := y*e.stride + s*w
				m.hashNew[s][y] = rowHash(e.srcY[o : o+w])
			}
		}
	})
}

// kept: the picture in the source planes is now what the decoder shows.
func (e *Encoder) kept() {
	m := e.mv
	e.rowsPar(func(r int) {
		if !m.stale[r] {
			return
		}
		m.stale[r] = false
		a, b := r*16*e.stride, (r+1)*16*e.stride
		copy(m.oldY[a:b], e.srcY[a:b])
		a, b = r*8*e.cstride, (r+1)*8*e.cstride
		copy(m.oldU[a:b], e.srcU[a:b])
		copy(m.oldV[a:b], e.srcV[a:b])
		for s := range m.hashOld {
			copy(m.hashOld[s][r*16:r*16+16], m.hashNew[s][r*16:r*16+16])
		}
	})
}

// find: the vertical shift most of the changed lines agree on, 0 when there is none. Only a line that is
// unique in the old picture may vote: an empty line fits anywhere.
func (e *Encoder) find() int {
	m := e.mv
	m.votes = [2*maxShift + 1]int32{}
	first, last := -1, -1 // the changed lines of macroblocks
	for r, st := range m.stale {
		if st {
			if first < 0 {
				first = r
			}
			last = r
		}
	}
	if first < 0 {
		return 0
	}
	from, to := max(0, first*16-maxShift), min(e.h, last*16+16+maxShift)
	for s := 0; s < strips; s++ {
		m.gen++
		old, now := m.hashOld[s], m.hashNew[s]
		for y := from; y < to; y++ {
			h := old[y]
			if y > from && h == old[y-1] {
				// a run of equal lines: whatever holds the hash is not unique
				if t := &m.tab[h>>51]; t.gen == m.gen && t.h == h {
					t.y = -1
				}
				continue
			}
			t := &m.tab[h>>51]
			if t.gen == m.gen {
				if t.h == h {
					t.y = -1
				}
				continue
			}
			*t = lineAt{h, int32(y), m.gen}
		}
		for r := first; r <= last; r++ {
			if !m.stale[r] {
				continue
			}
			for y := r * 16; y < min(r*16+16, e.h); y++ {
				h := now[y]
				if h == old[y] {
					continue
				}
				if t := &m.tab[h>>51]; t.gen == m.gen && t.h == h && t.y >= 0 {
					if d := int(t.y) - y; d >= -maxShift && d <= maxShift {
						m.votes[d+maxShift]++
					}
				}
			}
		}
	}
	best, most := 0, int32(minVotes-1)
	for i, v := range m.votes {
		if v > most {
			best, most = i-maxShift, v
		}
	}
	return best
}

// motion runs before it is chosen what is coded. Where the vector fits, the reconstruction becomes the
// moved one (that is the macroblock's prediction from here on), and a macroblock whose source is exactly
// the moved source is done: it shows what the decoder had, sharp where that was sharp.
func (e *Encoder) motion() {
	m := e.mv
	for i := range m.moved {
		m.moved[i], m.mvs[i] = false, vec{}
	}
	m.refA, m.refB = 0, 0
	m.dy = 0
	e.hashLines()
	dy := e.find()
	fa, fb := e.filmLines()
	if fb > fa && (dy > filmScroll || dy < -filmScroll) {
		dy = 0
	}
	if dy == 0 {
		if fb > fa {
			e.keepRef(fa, fb)
		}
		return
	}
	m.dy = dy
	first, last := e.mbh, -1
	for r, st := range m.stale {
		if st {
			first, last = min(first, r), max(last, r)
		}
	}
	H := e.mbh * 16
	// the lines anything below reads: the changed ones, where they were, and the chroma filter's reach
	a, b := max(0, min(first*16, first*16+dy)-8), min(H, max(last*16+16, last*16+16+dy)+8)
	if fb > fa {
		a, b = min(a, fa), max(b, fb)
	}
	e.keepRef(a, b)
	oldQ := append([]uint8(nil), e.mbQ...)
	e.rowsPar(func(r int) {
		y := r*16 + dy
		if !m.stale[r] || y < 0 || y+16 > H {
			return
		}
		for x := 0; x < e.mbw; x++ {
			mi := r*e.mbw + x
			if e.mbs[mi].dirty {
				e.moveMB(r, x, mi, y, oldQ)
			}
		}
	})
	e.hist = [128]int{}
	for _, q := range e.mbQ {
		e.hist[q]++
	}
}

// moveMB: macroblock mi (row r, column x), whose content may have come from line y.
func (e *Encoder) moveMB(r, x, mi, y int, oldQ []uint8) {
	m := e.mv
	dy := m.dy
	yo, yr := (r*e.stride+x)*16, y*e.stride+x*16
	exact := sadAt(e.srcY, yo, e.stride, m.oldY, yr, e.stride) == 0
	if !exact && sadAt(e.srcY, yo, e.stride, m.refY, yr, e.stride) >= sadAt(e.srcY, yo, e.stride, m.refY, yo, e.stride) {
		return
	}
	m.moved[mi], m.mvs[mi] = true, vec{int16(dy), 0}
	copy16x16(e.recY, yo, e.stride, m.refY, yr, e.stride)
	co := (r*e.cstride + x) * 8
	H := e.mbh * 8
	cy := r*8 + dy>>1
	// Colour is stored for every second line. An even vector moves it exactly; an odd one lands between
	// two lines, and the format says how that is filled in.
	near := true
	for pl := 0; pl < 2; pl++ {
		src, old, rec, ref := e.srcU, m.oldU, e.recU, m.refU
		if pl == 1 {
			src, old, rec, ref = e.srcV, m.oldV, e.recV, m.refV
		}
		if dy&1 == 0 {
			o := cy*e.cstride + x*8
			copy8x8(rec, co, e.cstride, ref, o, e.cstride)
			exact = exact && equal8x8(src, co, e.cstride, old, o, e.cstride)
			continue
		}
		for j := 0; j < 8; j++ {
			d := rec[co+j*e.cstride:][:8]
			s := src[co+j*e.cstride:][:8]
			var q [6][]byte
			for k := range q {
				q[k] = ref[min(max(cy+j+k-2, 0), H-1)*e.cstride+x*8:][:8]
			}
			for i := range d {
				d[i] = clip8((3*(int32(q[0][i])+int32(q[5][i])) - 16*(int32(q[1][i])+int32(q[4][i])) + 77*(int32(q[2][i])+int32(q[3][i])) + 64) >> 7)
				if v := int32(d[i]) - int32(s[i]); v < -oddTol || v > oddTol {
					near = false
				}
			}
		}
	}
	if !exact || !near {
		return // coded, from the moved prediction
	}
	e.mbs[mi].dirty = false
	below := y / 16
	if y%16 != 0 {
		below++
	}
	q := max(oldQ[y/16*e.mbw+x], oldQ[below*e.mbw+x])
	if dy&1 != 0 {
		q = max(q, restQ+1) // its colour is only nearly right: refined once the page stands
	}
	e.mbQ[mi] = q
}

// oddTol: after an odd vector the colour may be off by this much and the macroblock still counts as done.
const oddTol = 6

// choose: a changed macroblock is coded without the previous picture when a flat grey is already nearer to
// it than the prediction: new text over old text, or an empty place where something was.
func (e *Encoder) choose(mb *mbInfo, yo int) {
	var row [16]byte
	fill16(&row, byte((sadAt(e.srcY, yo, e.stride, row[:], 0, 0)+128)>>8))
	flat := sadAt(e.srcY, yo, e.stride, row[:], 0, 0)
	if flat+intraCost < mb.sad {
		mb.sad, mb.intra = flat, true
	}
}

// codeIntra codes what choose picked, after everything that has a prediction: an intra macroblock is made
// from its neighbours as they are in this picture, so these go one after the other.
func (e *Encoder) codeIntra(qOf *[5]uint8) {
	if e.sh != nil && (e.sh.anew > 0 || !e.sh.lean) {
		has := make([]bool, e.mbh)
		for i := range e.mbs {
			has[i/e.mbw] = has[i/e.mbw] || e.mbs[i].intra
		}
		e.wave(func(r int) bool { return has[r] }, func(x, r int, sc *scratch) {
			if mi := r*e.mbw + x; e.mbs[mi].intra {
				e.mv.moved[mi], e.mv.mvs[mi] = false, vec{}
				sel := e.mbs[mi].sel
				qs := &quants[qOf[sel]]
				e.codeMB(x, r, true, qs, sc)
				if e.byBlocks(sel) {
					e.codeB(x, r, false, qs, sc)
				}
			}
		})
		return
	}
	var sc scratch
	for r := 0; r < e.mbh; r++ {
		if !e.mv.stale[r] {
			continue
		}
		for x := 0; x < e.mbw; x++ {
			if mi := r*e.mbw + x; e.mbs[mi].intra {
				e.mv.moved[mi], e.mv.mvs[mi] = false, vec{}
				e.codeMB(x, r, true, &quants[qOf[e.mbs[mi].sel]], &sc)
			}
		}
	}
}

// intraCost: what the intra modes cost over an inter macroblock, as a difference summed over its pixels.
const intraCost = 128

// budget: what the line carries in the time since the last picture that went in, in bits, and the most one
// picture may have.
func (m *mover) budget(rate, fps float64, at time.Time) (since, most float64) {
	dt := 1 / fps
	if !at.IsZero() && !m.lastIn.IsZero() {
		dt = min(max(at.Sub(m.lastIn).Seconds(), 0), 0.5)
	}
	m.lastIn = at
	return rate * dt, rate * maxPictureMs / 1000
}

// rest: nothing changed, the picture is sharp and the line had its sign of life.
func (e *Encoder) rest(at time.Time) bool {
	m := e.mv
	if at.IsZero() || m.lastOut.IsZero() || at.Sub(m.lastOut) >= m.restEvery {
		return false
	}
	return e.sharp()
}

// sharp: all that changed was coded, and nothing is coarser than restQ.
func (e *Encoder) sharp() bool {
	for i := range e.mbs {
		if e.mbs[i].dirty {
			return false
		}
	}
	for q := restQ + 1; q < len(e.hist); q++ {
		if e.hist[q] != 0 {
			return false
		}
	}
	return true
}

func (b *boolEnc) mvPart(v int, p *[19]uint8) {
	const (
		isShort, sign, short, long = 0, 1, 2, 9
		longBits                   = 10
	)
	x := v
	if x < 0 {
		x = -x
	}
	if x < 8 {
		b.put(p[isShort], false)
		b.put(p[short], x&4 != 0)
		if x < 4 {
			b.put(p[short+1], x&2 != 0)
			b.put(p[short+2+x>>1], x&1 != 0)
		} else {
			b.put(p[short+4], x&2 != 0)
			b.put(p[short+5+x>>1&1], x&1 != 0)
		}
		if x == 0 {
			return
		}
	} else {
		b.put(p[isShort], true)
		for i := 0; i < 3; i++ {
			b.put(p[long+i], x>>i&1 != 0)
		}
		for i := longBits - 1; i > 3; i-- {
			b.put(p[long+i], x>>i&1 != 0)
		}
		if x > 15 {
			b.put(p[long+3], x&8 != 0)
		}
	}
	b.put(p[sign], v < 0)
}

// putInter writes the vector of an inter macroblock: none, the nearest or the next of its neighbours', or a new
// one as the difference to theirs. What the neighbours above, to the left and above left did decides the
// probabilities (the steps are those of vp8_find_near_mvs in RFC 6386). No vector points out of the
// picture, so a neighbour's never has to be cut.
func (e *Encoder) putInter(b *boolEnc, r, x, mi int) {
	m := e.mv
	var near [4]vec // 0: the base of a new one, 1: the nearest, 2: the next
	var cnt [4]int
	k := 0
	at := func(i, weight int) {
		if e.mbs[i].intra {
			return
		}
		v := m.mvs[i]
		if v == (vec{}) {
			cnt[0] += weight
			return
		}
		if k == 0 || v != near[k] {
			k++
			near[k] = v
		}
		cnt[k] += weight
	}
	if r > 0 {
		at(mi-e.mbw, 2)
	}
	if x > 0 {
		at(mi-1, 2)
	}
	if r > 0 && x > 0 {
		at(mi-e.mbw-1, 1)
	}
	if cnt[3] > 0 && near[3] == near[1] {
		cnt[1]++
	}
	cnt[3] = 0 // from here on: neighbours with a vector for each quarter, which this encoder never has
	if cnt[2] > cnt[1] {
		cnt[1], cnt[2] = cnt[2], cnt[1]
		near[1], near[2] = near[2], near[1]
	}
	if cnt[1] >= cnt[0] {
		near[0] = near[1]
	}
	v := m.mvs[mi]
	b.put(modeContexts[cnt[0]][0], v != vec{})
	if v == (vec{}) {
		return
	}
	b.put(modeContexts[cnt[1]][1], v != near[1])
	if v == near[1] {
		return
	}
	b.put(modeContexts[cnt[2]][2], v != near[2])
	if v == near[2] {
		return
	}
	b.put(modeContexts[cnt[3]][3], false)
	b.mvPart(4*int(v.y-near[0].y), &mvProbRow) // in quarters of a pixel
	b.mvPart(4*int(v.x-near[0].x), &mvProbCol)
}

// note counts a picture for the log. ms: the time it took. ef nil: the rate control dropped it.
func (e *Encoder) note(at time.Time, key bool, ef *media.EncodedFrame, changed bool, ms float64) {
	m := e.mv
	if ef != nil {
		m.lastOut = at
		m.Motion = Motion{Total: len(e.mbs)}
		if !key {
			m.DY = m.dy
			for i := range e.mbs {
				if m.moved[i] {
					m.Moved++
				}
				if e.mbs[i].nz != 0 {
					m.Coded++
				}
				if e.mbs[i].intra {
					m.Intra++
				}
			}
		}
	}
	if m.logf == nil || at.IsZero() {
		return
	}
	s := &m.sec
	if !s.from.IsZero() && at.Sub(s.from) >= time.Second {
		m.say(at)
	}
	if !changed && !key {
		return
	}
	if s.from.IsZero() {
		s.from = at
	}
	if ef == nil {
		s.dropped++
		return
	}
	if key {
		s.keys++
	}
	if m.DY != 0 {
		if s.vectors == 0 {
			s.minDY, s.maxDY = m.DY, m.DY
		}
		s.vectors++
		s.minDY, s.maxDY = min(s.minDY, m.DY), max(s.maxDY, m.DY)
	}
	s.pictures++
	s.moved += m.Moved
	s.coded += m.Coded
	s.mbs += m.Total
	s.qms += e.lastQ
	s.qMax = max(s.qMax, e.lastQ)
	s.bytes += len(ef.Data)
	s.ms += ms
	s.msMax = max(s.msMax, ms)
}

func (m *mover) say(at time.Time) {
	s := &m.sec
	n := max(s.pictures, 1)
	m.logf("vp8 scroll: %.1f s, %d new pictures (%d key, %d dropped), %d with a vector (%d to %d lines), moved %d %%, coded %d %%, quantiser index %d (worst %d), %d bytes and %.1f ms a picture (worst %.1f)",
		at.Sub(s.from).Seconds(), s.pictures, s.keys, s.dropped, s.vectors, s.minDY, s.maxDY, s.moved*100/max(s.mbs, 1), s.coded*100/max(s.mbs, 1),
		s.qms/n, s.qMax, s.bytes/n, s.ms/float64(n), s.msMax)
	*s = second{}
}

func (m Motion) String() string {
	return fmt.Sprintf("vector %d, moved %d, coded %d (intra %d) of %d", m.DY, m.Moved, m.Coded, m.Intra, m.Total)
}

// keyGuess: the quantiser index at which a key frame of this picture fits the budget. The whole screen coded
// again and again until it fits is what makes a key frame slow, so it is tried on two rows of macroblocks out
// of sixteen; only the second of each pair counts, the first is there for it to be predicted from.
func (e *Encoder) keyGuess(q int, budget float64) int {
	if e.mbh < 32 {
		return q
	}
	var sc scratch
	b := &e.parts[0]
	for try := 0; try < 4; try++ {
		b.reset()
		rows := 0
		for r := 7; r+1 < e.mbh; r += 16 {
			for k := r; k < r+2; k++ {
				for x := 0; x < e.mbw; x++ {
					e.codeMB(x, k, true, &quants[q], &sc)
				}
			}
			rows++
			for x := 0; x < e.mbw; x++ {
				mi := (r+1)*e.mbw + x
				if e.mbs[mi].nz == 0 {
					continue
				}
				var left uint32
				if x > 0 {
					left = e.mbs[mi-1].nz
				}
				e.writeMBTokens(b, mi, left, e.mbs[mi-e.mbw].nz)
			}
		}
		size := float64(len(b.buf))*float64(e.mbh)/float64(rows) + float64(len(e.mbs))/3
		nq := qForStep(size * qstep(q) / (budget * 0.75))
		if size < budget*0.9 && nq >= q-q/8 || nq == q {
			break
		}
		q = nq
	}
	return q
}
