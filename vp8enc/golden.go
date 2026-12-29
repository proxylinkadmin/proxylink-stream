// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import "time"

// Repair after a loss without a key frame.
//
// VP8 keeps three pictures: the last one, "golden" and "altref". Every key frame sets all three. Here one of
// golden and altref, the older one, is set again to a picture that was shown when three
// seconds have gone by (a copy inside the decoder; it costs two bits). When a picture is lost for good, the
// next one is made from one of the two alone: what did not change since then is there at once and sharp, the
// rest is coded anew.
//
// That is right only for a decoder that HAS the picture meant. So every picture has a number, and whoever asks
// says the number of the last one that was decoded. Two are kept because the picture that carries the newest
// mark may be the lost one; the older one is then still the same for everybody. When both marks are younger,
// or nothing is known (a new viewer, the recorder), it is a key frame as before.

type golden struct {
	ref   [2]refPic // golden, altref
	at    time.Time // when the last mark was made
	stale bool      // something was coded since
	use   int       // the picture in hand is made from: 0 the last one, 1 golden, 2 altref
	tell  int       // the picture in hand marks: 0 none, 1 golden, 2 altref
}

type refPic struct {
	y, u, v []byte
	q       []uint8
	diff    []bool // the source changed there since
	mark    uint64 // the picture that carried the mark: whoever decoded it has this one. 0: there is none
}

func (e *Encoder) newRef() refPic {
	return refPic{y: make([]byte, len(e.recY)), u: make([]byte, len(e.recU)), v: make([]byte, len(e.recV)),
		q: make([]uint8, len(e.mbs)), diff: make([]bool, len(e.mbs))}
}

// goldenEvery: the least time between two marks, so that of the two pictures kept one is older than that. A
// browser says that it has lost a picture up to 3 s after it did.
const goldenEvery = 3 * time.Second

// due: this picture is to carry a mark. After a key frame the first one is made as soon as the page is sharp.
func (g *golden) due(e *Encoder) bool {
	return g.use == 0 && g.stale && (e.mv.at.Sub(g.at) >= goldenEvery || g.ref[1].mark == 0 && e.sharp())
}

// markGolden: the reconstruction as it is now is kept from the picture in hand on, in the older of the two. A
// key frame sets both; it is kept once.
func (e *Encoder) markGolden(key bool) {
	g := e.gold
	i := 0
	if !key && g.ref[1].mark < g.ref[0].mark {
		i = 1
	}
	if g.tell = i + 1; key {
		g.tell, g.ref[1].mark = 0, 0
	}
	p := &g.ref[i]
	copy(p.y, e.recY)
	copy(p.u, e.recU)
	copy(p.v, e.recV)
	copy(p.q, e.mbQ)
	for mi := range p.diff {
		p.diff[mi] = e.mbs[mi].dirty
	}
	g.stale, p.mark, g.at = false, e.number+1, e.mv.at
}

// Number is the number of the last picture that came out; the first is 1.
func (e *Encoder) Number() uint64 { return e.number }

// RequestRepair: a viewer has lost a picture for good. lastGood is the number of the last picture it decoded.
// The next picture then needs nothing after that. From any goroutine.
func (e *Encoder) RequestRepair(lastGood uint64) {
	if lastGood == 0 {
		e.wantKey.Store(true)
		return
	}
	// two viewers: the one that has less
	for {
		was := e.wantRepair.Load()
		if was != 0 && was <= lastGood || e.wantRepair.CompareAndSwap(was, lastGood) {
			return
		}
	}
}

// fromGolden puts the encoder back to the newest picture kept that the viewer has. False: it has none.
func (e *Encoder) fromGolden(lastGood uint64) bool {
	if e.gold == nil {
		return false
	}
	use := 0
	for i := range e.gold.ref {
		if m := e.gold.ref[i].mark; m != 0 && m <= lastGood && (use == 0 || m > e.gold.ref[use-1].mark) {
			use = i + 1
		}
	}
	if use == 0 {
		return false
	}
	for i := range e.gold.ref {
		if e.gold.ref[i].mark > lastGood {
			e.gold.ref[i].mark = 0 // the picture that carried it was lost: this viewer never gets that one
		}
	}
	g := &e.gold.ref[use-1]
	copy(e.recY, g.y)
	copy(e.recU, g.u)
	copy(e.recV, g.v)
	copy(e.mbQ, g.q)
	e.hist = [128]int{}
	for i := range e.mbs {
		e.hist[e.mbQ[i]]++
		if g.diff[i] {
			e.mbs[i].dirty = true
			e.mv.stale[i/e.mbw] = true
		}
	}
	e.gold.use = use
	return true
}
