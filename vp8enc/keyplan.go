// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// What a key frame looks like with SetSharp.
//
// A key frame is late by what it weighs: it can be shown when its last byte is there. So there are two:
//   - WHOLE: every macroblock at keyQ, sharp to the eye. Whoever has a picture keeps looking at it until this
//     one replaces it, and sees nothing happen.
//   - PARTS: sharp around the place the person looks at, as much as keyFirst of the line carries, and a mosaic
//     everywhere else. The rest follows in pictures of maxPictureMs, the nearest first. For whoever has nothing
//     to look at yet, and for a line on which WHOLE would take too long.
//
// The parts that follow are coded without the mosaic they replace, so the mosaic is all that is spent twice.

const (
	// keyQ: the quantiser index a key frame is planned with. How sharp the page gets by it is measured on a
	// sample; where that is more than keyDB, a coarser one down to keyCoarsest does.
	keyQ        = 44
	keyCoarsest = 60
	keyDB       = 35.8
	// a step of the quantiser index, around keyQ, on pages of text: so many dB, and such a part of the size
	dbPerQ, sizePerQ = 0.22, 0.011
	// keyFinest: an easy page goes down to this in the key frame itself.
	keyFinest = 24
	// keyFirst: the line's time a first picture may take.
	keyFirst = 300 * time.Millisecond
	// keyEasy: a page that takes less than this is sent finer, up to this.
	keyEasy = 60 * time.Millisecond
	// keyWhole: the line's time a WHOLE key frame may take when the viewers have a picture to look at.
	keyWhole = 700 * time.Millisecond
	// mosaicQ: the mosaic's quantiser index.
	mosaicQ = 120
	// mosaicMark: what mbQ says of a macroblock that is still a mosaic, and of no other. A picture of a fast scroll
	// may be as coarse as the quantiser goes; it is not taken for a mosaic and made anew while it moves.
	mosaicMark = 127
	// nearMBs: so many macroblocks around the focus are made as sharp as keyQ makes them, however little the
	// rest of the page needs.
	nearMBs = 1200
)

// KeyPlan is what the last key frame was.
type KeyPlan struct {
	Whole    bool
	Q        int // of what is sharp in it
	Sharp    int // macroblocks coded sharp
	Estimate int // bytes a whole one was reckoned to have
	Bytes    int
	Kept     bool // the one made before for the same picture
}

// LastKeyPlan is what the last key frame was. Zero without SetSharp.
func (e *Encoder) LastKeyPlan() KeyPlan {
	if e.sh == nil {
		return KeyPlan{}
	}
	return e.sh.last
}

// SetFocus says where the person looks, in pixels: the pointer. From any goroutine. Negative: not known, then
// the place that changed last counts.
func (e *Encoder) SetFocus(x, y int) {
	if e.sh == nil {
		return
	}
	if x < 0 || y < 0 {
		e.sh.focus.Store(-1)
		return
	}
	x, y = min(x/16, e.mbw-1), min(y/16, e.mbh-1) // the size may have changed since the pointer moved
	e.sh.focus.Store(int64(x)<<32 | int64(y))
}

// sortByFocus puts the macroblocks in the order in which they are made sharp: what changed in the last two
// seconds before the change in hand, then by the distance from the pointer. Without a pointer the middle of
// what changed last takes its place, and without that the picture's upper middle.
func (e *Encoder) sortByFocus() {
	s := e.sh
	fx, fy := e.mbw/2, e.mbh/3
	if f := s.focus.Load(); f >= 0 {
		fx, fy = int(f>>32), int(int32(f))
	} else if newest := slices.Max(s.when); newest > slices.Min(s.when) {
		x0, x1, y0, y1 := e.mbw, 0, e.mbh, 0
		for mi, w := range s.when {
			if w == newest {
				x0, x1 = min(x0, mi%e.mbw), max(x1, mi%e.mbw)
				y0, y1 = min(y0, mi/e.mbw), max(y1, mi/e.mbw)
			}
		}
		fx, fy = (x0+x1)/2, (y0+y1)/2
	}
	// a line of text is wide: what lies to the side counts as nearer than what lies above. Counted into
	// buckets, for this runs with every picture while the screen gets sharp.
	dist := func(mi int) int {
		dx, dy := mi%e.mbw-fx, mi/e.mbw-fy
		return max(dx, -dx) + 2*max(dy, -dy)
	}
	count := make([]int32, e.mbw+2*e.mbh+2)
	for mi := range e.mbs {
		count[dist(mi)+1]++
	}
	for i := 1; i < len(count); i++ {
		count[i] += count[i-1]
	}
	for mi := range e.mbs {
		d := dist(mi)
		s.order[count[d]] = int32(mi)
		count[d]++
	}
}

// detail is what a macroblock's coded size goes by: how much its pixels differ from their neighbours.
func (e *Encoder) detail(mi int) uint32 {
	yo := (mi/e.mbw*e.stride + mi%e.mbw) * 16
	var d int32
	for j := 0; j < 16; j++ {
		p := (*[16]byte)(e.srcY[yo+j*e.stride:])
		q := p
		if j > 0 {
			q = (*[16]byte)(e.srcY[yo+(j-1)*e.stride:])
		}
		for i := 1; i < 16; i++ {
			d += min(iabs(int32(p[i])-int32(p[i-1])), iabs(int32(p[i])-int32(q[i])))
		}
	}
	return uint32(d)
}

// sampleKey: how large the picture gets as a whole at q, reckoned from two rows of macroblocks out of sixteen
// (keyGuess says why), and how sharp, in dB. The probabilities are the ones the sample itself would get.
func (e *Encoder) sampleKey(q int) (size, db float64) {
	var rows []int
	for r := 7; r+1 < e.mbh; r += 16 {
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return 0, 0
	}
	n := max(1, min(e.workers, len(rows)))
	e.par(n, func(g int) {
		var sc scratch
		for i := g; i < len(rows); i += n {
			for r := rows[i]; r < rows[i]+2; r++ {
				for x := 0; x < e.mbw; x++ {
					e.mbs[r*e.mbw+x].sel = selChanged // what the last picture made of it (a film) does not count
					e.codeMB(x, r, true, &quants[q], &sc)
					e.codeB(x, r, true, &quants[q], &sc)
				}
			}
		}
	})
	t, extra, modes := &e.sh.counts[0], int64(0), int64(0)
	detail, sse := 0.0, 0.0
	for _, r := range rows {
		y2 := false
		for x := 0; x < e.mbw; x++ {
			mi := (r+1)*e.mbw + x
			mb := &e.mbs[mi]
			modes += 512
			detail += float64(e.detail(mi))
			sse += float64(sse16(e.srcY, e.recY, ((r+1)*e.stride+x)*16, e.stride))
			if mb.bpred {
				for i, m := range mb.bm {
					a, l := e.ctxB(mi, x, r+1, i)
					modes += int64(kfBModeCost[a][l][m])
				}
			}
			var left uint32
			if x > 0 {
				left = e.mbs[mi-1].nz&^(1<<24) | b2u(y2)<<24
			}
			if mb.nz != 0 {
				e.countMB(t, &extra, mi, left, e.mbs[mi-e.mbw].nz)
			}
			if !mb.bpred {
				y2 = mb.nz>>24&1 != 0
			}
		}
	}
	bits := t.best(&e.sh.cost) // and the modes of the picture itself are chosen by these
	*t = tokCounts{}
	bits += float64(extra) + float64(modes)/256
	if detail > 1000 {
		e.sh.kFine = min(max(bits*qstep(q)/detail, 0.05), 20)
	}
	mse := max(sse/float64(256*e.mbw*len(rows)), 0.01)
	return bits*float64(e.mbh)/float64(len(rows))/8 + 300, 10 * math.Log10(255*255/mse)
}

// sse16: the squared error of a macroblock's brightness.
func sse16(a, b []byte, o, stride int) int64 {
	var sum int64
	for j := 0; j < 16; j++ {
		s, r := (*[16]byte)(a[o+j*stride:]), (*[16]byte)(b[o+j*stride:])
		for i := range s {
			d := int64(s[i]) - int64(r[i])
			sum += d * d
		}
	}
	return sum
}

// keyKept is the last WHOLE key frame and the picture it gives. The screen that stands still is asked for a key
// frame again and again (every viewer that comes, the recorder): then it is there already.
type keyKept struct {
	ok      bool // the source is still the one it was made of
	data    []byte
	y, u, v []byte
	q       []uint8
	plan    KeyPlan
}

func (e *Encoder) keepKey(data []byte) {
	k := &e.sh.kept
	k.ok = true
	k.data = append(k.data[:0], data...)
	k.y, k.u, k.v = append(k.y[:0], e.recY...), append(k.u[:0], e.recU...), append(k.v[:0], e.recV...)
	k.q = append(k.q[:0], e.mbQ...)
	k.plan = e.sh.last
}

func (e *Encoder) encodeKeySharp() []byte {
	e.segQ = nil // a film's; the key frame has two of its own
	s := e.sh
	if s.moved.Swap(false) {
		s.kept.ok = false
	}
	if k := &s.kept; k.ok && float64(len(k.data)) <= float64(e.bitrate.Load())/8*keyWhole.Seconds() {
		copy(e.recY, k.y)
		copy(e.recU, k.u)
		copy(e.recV, k.v)
		copy(e.mbQ, k.q)
		s.last = k.plan
		s.last.Kept = true
		return e.keyDone(k.data, k.plan.Q)
	}
	rate := float64(e.bitrate.Load()) / 8 // bytes a second
	first := rate * keyFirst.Seconds()
	limit := first // what a WHOLE one may have
	if e.started {
		limit = rate * keyWhole.Seconds()
	}
	q := keyQ
	size, db := e.sampleKey(q)
	// the coarsest that is still sharp, and what it takes
	s.target = keyQ
	if db > keyDB {
		s.target = min(keyCoarsest, keyQ+int((db-keyDB)/dbPerQ))
	}
	perQ := sizePerQ
	if s.target > keyQ+8 { // much to spare, a photo: there the size falls faster than on text
		s2, d2 := e.sampleKey(s.target)
		for d2 < keyDB-0.8 && s.target > keyQ+2 {
			s.target -= 2
			d2 += 2 * dbPerQ
		}
		perQ = max(perQ, (1-s2/size)/float64(s.target-keyQ))
	}
	at := func(q int) float64 { return size * max(0.1, 1-perQ*float64(q-keyQ)) }
	small := e.mbh < 9 // no sample: such a picture is small whatever it holds
	all := small || at(s.target) <= limit
	switch easy := rate * keyEasy.Seconds(); {
	case !all:
		q = keyQ // the part he looks at
	case !small && size < easy:
		q = keyFinest
		if s2, _ := e.sampleKey(q); s2 > easy {
			q = keyQ - int(float64(keyQ-keyFinest)*(easy-size)/(s2-size))
		}
	default:
		for q < s.target && at(q) > first {
			q++
		}
	}
	s.last = KeyPlan{Estimate: int(at(q))}
	e.sortByFocus()
	s.segQ = [2]int{q, 0}
	n := len(e.mbs)
	if !all {
		// what the mosaic takes: found out by making it (it costs a few milliseconds)
		s.segQ[1] = mosaicQ
		left := (first - float64(n)*1.3) * 8 * qstep(q)
		for i := range s.fine {
			s.fine[i] = false
		}
		n = 0
		for _, mi := range s.order {
			need := s.kFine*float64(e.detail(int(mi))) + 16*qstep(q)
			if left < need && n > 0 {
				break
			}
			left -= need
			s.fine[mi] = true
			n++
		}
	}
	e.wave(func(int) bool { return true }, func(x, r int, sc *scratch) {
		mi := r*e.mbw + x
		mb := &e.mbs[mi]
		mb.sel = selChanged
		if all || s.fine[mi] {
			e.codeMB(x, r, true, &quants[q], sc)
			e.codeB(x, r, true, &quants[q], sc)
			e.mbQ[mi] = uint8(q)
		} else {
			mb.sel = selNone
			e.codeMosaic(x, r, &quants[mosaicQ], sc)
			e.mbQ[mi] = mosaicMark
		}
		if e.exact(mi) {
			e.mbQ[mi] = 0
		}
	})
	s.segP = clampProb(n, len(e.mbs))
	data := e.assemble(true, q)
	if !all {
		e.learnFine(q, e.catBytes[selChanged], func(mi int) bool { return s.fine[mi] })
	}
	s.segQ[1] = 0
	s.last.Whole, s.last.Q, s.last.Sharp, s.last.Bytes = all, q, n, len(data)
	if all {
		e.keepKey(data)
	}
	return e.keyDone(data, q)
}

// keyDone: what the encoder must know once a key frame is made.
func (e *Encoder) keyDone(data []byte, q int) []byte {
	rate := float64(e.bitrate.Load()) / 8
	e.hist = [128]int{}
	for i := range e.mbs {
		e.mbs[i].dirty = false
		e.hist[e.mbQ[i]]++
	}
	e.keyOverCap = e.cfg.KeyMaxBytes > 0 && len(data) > e.cfg.KeyMaxBytes
	e.frameNo = 0
	e.lastQ = q
	target, _ := e.mv.budget(rate*8, float64(e.cfg.FPS), e.mv.at)
	e.mv.dy, e.mv.changed = 0, true
	e.hashLines()
	e.kept()
	e.markGolden(true)
	e.buf += float64(len(data)*8) - target
	e.buf = max(e.buf, -rate*8*0.3)
	return data
}

// exact: the macroblock is shown as it is, there is nothing to make better.
func (e *Encoder) exact(mi int) bool {
	x, r := mi%e.mbw, mi/e.mbw
	yo, co := (r*e.stride+x)*16, (r*e.cstride+x)*8
	return sadAt(e.srcY, yo, e.stride, e.recY, yo, e.stride) == 0 && equal8x8(e.srcU, co, e.cstride, e.recU, co, e.cstride) &&
		equal8x8(e.srcV, co, e.cstride, e.recV, co, e.cstride)
}

// learnFine corrects kFine by what the sharp macroblocks of the picture just written really took.
func (e *Encoder) learnFine(q int, bytes int64, of func(mi int) bool) {
	sum, n := 0.0, 0
	for mi := range e.mbs {
		if of(mi) {
			sum += float64(e.detail(mi))
			n++
		}
	}
	if sum > float64(n) && n > 0 {
		bits := float64(bytes)*8 + float64(n)*24
		e.sh.kFine = math.Max(0.1, mix(e.sh.kFine, bits*qstep(q)/sum))
	}
}

// codeMosaic: a macroblock as 4x4 squares of one brightness and one colour, roughly. That tells windows,
// pictures and paragraphs apart and costs about a byte where little happens.
func (e *Encoder) codeMosaic(mbx, mby int, qs *quantSet, sc *scratch) {
	mi := mby*e.mbw + mbx
	mb := &e.mbs[mi]
	yo, co := (mby*e.stride+mbx)*16, (mby*e.cstride+mbx)*8
	mb.intra, mb.bpred = true, false
	e.predictIntra(mbx, mby, mb, sc)
	lv := (*[400]int16)(e.levels[mi*400 : mi*400+400])
	eob := (*[25]uint8)(e.eobs[mi*25 : mi*25+25])
	*eob = [25]uint8{}
	mb.nz = 0
	var in, c, dq, dcs [16]int32
	for b := 0; b < 16; b++ {
		var sum int32
		for j := 0; j < 4; j++ {
			s, p := e.srcY[yo+((b>>2)*4+j)*e.stride+(b&3)*4:][:4], sc.pred[((b>>2)*4+j)*16+(b&3)*4:][:4]
			for i := range s {
				sum += int32(s[i]) - int32(p[i])
			}
		}
		in[b] = (8*sum + 7) >> 4
	}
	fwht4(&in, &c)
	l2 := lv[24*16 : 25*16]
	for n := 0; n < 16; n++ {
		z := zigzag[n]
		q, iq := qs.y2ac, qs.iy2ac
		if n == 0 {
			q, iq = qs.y2dc, qs.iy2dc
		}
		l := int32(0)
		if n < mosaicKeep {
			l = quantize(c[z], iq, q*48>>7)
		}
		l2[n], dq[z] = int16(l), l*q
		if l != 0 {
			eob[24] = uint8(n + 1)
		}
	}
	if eob[24] != 0 {
		mb.nz = 1 << 24
		iwht4(&dq, &dcs)
	}
	for b := 0; b < 16; b++ {
		dcAdd((dcs[b]+4)>>3, sc.pred[:], (b>>2)*64+(b&3)*4, 16, e.recY, yo+((b>>2)*e.stride+(b&3))*4, e.stride)
	}
	for pl := 0; pl < 2; pl++ {
		src, rec, pred := e.srcU, e.recU, sc.predU[:]
		if pl == 1 {
			src, rec, pred = e.srcV, e.recV, sc.predV[:]
		}
		for b := 0; b < 4; b++ {
			po, o := (b>>1)*32+(b&1)*4, co+((b>>1)*e.cstride+(b&1))*4
			var sum int32
			for j := 0; j < 4; j++ {
				for i := 0; i < 4; i++ {
					sum += int32(src[o+j*e.cstride+i]) - int32(pred[po+j*8+i])
				}
			}
			l := quantize((8*sum+7)>>4, qs.iuvdc, qs.uvdc*48>>7)
			blk := 16 + pl*4 + b
			lv[blk*16] = int16(l)
			if l != 0 {
				eob[blk] = 1
				mb.nz |= 1 << uint(blk)
			}
			dcAdd((l*qs.uvdc+4)>>3, pred, po, 8, rec, o, e.cstride)
		}
	}
}

// mosaicKeep: so many of the sixteen frequencies of the squares' brightness are sent.
var mosaicKeep = 6

// sharpen picks what this picture makes sharp, in the order of sortByFocus, and marks it for codeIntra.
// avail: bits. film: one plays beside it. Then it is the mosaic only, and all of it gets what the place he looks at
// gets, for what is left over is made finer only slowly. It returns how many macroblocks, and the quantiser index for them.
func (e *Encoder) sharpen(avail float64, film bool) (int, int) {
	s := e.sh
	coarse := func(mi int) bool {
		q := int(e.mbQ[mi])
		if (s.passing || film) && !e.waits(mi) {
			return false
		}
		return q > s.target+s.target/4 && e.mbs[mi].sel == selNone && !e.mv.playing(mi)
	}
	some := false
	for mi := 0; mi < len(e.mbs) && !some; mi++ {
		some = coarse(mi)
	}
	if !some { // the rule while a film plays
		return 0, 0
	}
	e.sortByFocus()
	q, left, n := 0, 0.0, 0
	for i, mi := range s.order {
		mb := &e.mbs[mi]
		if !coarse(int(mi)) {
			continue
		}
		if n == 0 {
			if q = s.target; i < nearMBs || film {
				q = min(q, keyQ)
			}
			left = avail * qstep(q)
		}
		need := s.kFine*float64(e.detail(int(mi))) + 24*qstep(q)
		if left < need && n > 0 {
			break
		}
		left -= need
		mb.sel, mb.intra = selRefine, true
		n++
	}
	s.anew = n
	return n, q
}

// mosaicShare: so much of the line at least goes to what waits, as long as anything does while something moves.
// Without it a film takes the whole line and the page beside it stays coarse for as long as it plays. It is counted
// over time (sharp.owed) and not of each picture: what moves may be more than the line takes even at the coarsest
// quantiser, and then there are fewer pictures, each of them too large. owedMost, in seconds of the line, is the
// most that comes at once.
const (
	mosaicShare = 0.25
	owedMost    = 0.1
)

// mosaicLeft: something waits to be made sharp, and no film plays there.
func (e *Encoder) mosaicLeft() bool {
	for mi := range e.mbQ {
		if e.waits(mi) && e.mbs[mi].sel == selNone && !e.mv.playing(mi) {
			return true
		}
	}
	return false
}

// waits: the place is a mosaic, or a scroll or a new page left it coarse and nothing has touched it for waitAfter.
// It is made sharp in one go, also beside something that goes on moving.
func (e *Encoder) waits(mi int) bool {
	q := int(e.mbQ[mi])
	return q == mosaicMark || q > e.sh.target+e.sh.target/4 && e.mv.at.UnixNano()-e.sh.when[mi] > int64(waitAfter)
}

const waitAfter = time.Second

// planMosaic: something moves, and beside it the mosaic is made sharp with its share, in a segment with the
// quantiser a page at rest gets. So each place is coded once, and not again when the movement ends.
func (e *Encoder) planMosaic(qOf *[5]uint8, avail float64) int {
	n, fine := e.sharpen(max(avail*mosaicShare, e.sh.owed), false)
	if n > 0 {
		e.sh.owed = 0
		qOf[selRefine] = uint8(fine)
		e.segments(qOf)
	}
	return n
}

// keyLog: a line for each key frame, once the picture has 35 dB again. For tests: it measures the whole
// picture after each encoding until then.
type keyLog struct {
	on           bool
	asked        time.Time
	first        string
	pics, bytes  int
	ms, all, was float64
}

// LogKeys switches the line on. Together with SetMotion(logf); without SetSharp it does the same for the old
// key frames.
func (e *Encoder) LogKeys() { e.keyLog.on = true }

func (e *Encoder) sawKey(at time.Time, key bool, size int, ms float64) {
	k := &e.keyLog
	if !k.on || e.mv.logf == nil {
		return
	}
	if key {
		p := e.LastKeyPlan()
		how := "whole"
		if e.sh != nil && !p.Whole {
			how = "parts"
		}
		if p.Kept {
			how += ", kept"
		}
		*k = keyLog{on: true, asked: at, first: fmt.Sprintf("%s, quantiser index %d, %d bytes, %.0f ms", how, e.lastQ, size, ms), was: -1}
	}
	if k.asked.IsZero() {
		return
	}
	k.pics++
	k.bytes += size
	k.all += ms
	mse := 0.0
	for mi := range e.mbs {
		mse += float64(sse16(e.srcY, e.recY, (mi/e.mbw*e.stride+mi%e.mbw)*16, e.stride))
	}
	db := 10 * math.Log10(255*255/math.Max(mse/float64(256*len(e.mbs)), 0.01))
	if k.was < 0 {
		k.was = db
	}
	if db >= 35 || k.pics > 400 {
		e.mv.logf("vp8 key: %s, %.1f dB; %.1f dB with picture %d, encoded %.0f ms after the key frame was begun, %d bytes and %.0f ms of encoding in all",
			k.first, k.was, db, k.pics, float64(at.Sub(k.asked).Microseconds())/1000+ms, k.bytes, k.all)
		k.asked = time.Time{}
	}
}
