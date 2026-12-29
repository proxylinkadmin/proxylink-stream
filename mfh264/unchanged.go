// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import "fmt"

// A picture that says "nothing changed", made without the encoder.
//
// A still screen used to be encoded again at every turn, and Windows' software encoder takes nearly as long for
// it as for a new picture. In H.264 a P picture whose every macroblock is skipped is a copy of the picture
// before it, and takes a few bytes. It is a reference picture like every other, so it counts in frame_num: all
// that the encoder makes after it, until the next key frame, gets its frame_num moved on by as many as were
// put in between (fix).
//
// The encoder does not know of them, and need not: its reference is the last picture it made, and that is what
// the decoder has, copied. This holds only for a stream with ONE reference picture that names nothing by its
// number, which is what Windows' software encoder makes of our settings: Constrained Baseline, CAVLC, one
// reference, picture order type 2. The parameter sets and every slice header are looked at; at the first thing
// that is not so, no such picture is made any more and the encoder repeats pictures as before.
type unchanged struct {
	sps, pps bool // seen and as described above
	why      string
	fnBits   uint
	mbs      uint32
	ppsID    uint32
	deblock  bool // the slice header has the deblocking fields

	have  bool   // a picture came out since the last start, so there is one to copy
	shift uint32 // pictures put in since the last key frame
	last  uint32 // frame_num of the last picture sent
	ref   byte   // nal_ref_idc of the encoder's P pictures
	aud   bool   // the encoder begins its pictures with an access unit delimiter
}

func (n *unchanged) no(f string, x ...any) {
	if n.why == "" {
		n.why = fmt.Sprintf(f, x...)
	}
}

// bitReader reads an RBSP (no emulation bytes). Past the end it gives zeros and sets bad.
type bitReader struct {
	b   []byte
	at  uint
	bad bool
}

func (r *bitReader) u(n uint) (v uint32) {
	for ; n > 0; n-- {
		i := r.at >> 3
		if i >= uint(len(r.b)) {
			r.bad = true
			return 0
		}
		v = v<<1 | uint32(r.b[i]>>(7-r.at&7)&1)
		r.at++
	}
	return v
}

func (r *bitReader) ue() uint32 {
	z := uint(0)
	for r.u(1) == 0 {
		if z++; z > 31 || r.bad {
			r.bad = true
			return 0
		}
	}
	return 1<<z - 1 + r.u(z)
}

type bitWriter struct {
	b []byte
	n uint
}

func (w *bitWriter) u(v uint32, n uint) {
	for ; n > 0; n-- {
		if w.n&7 == 0 {
			w.b = append(w.b, 0)
		}
		w.b[w.n>>3] |= byte(v>>(n-1)&1) << (7 - w.n&7)
		w.n++
	}
}

func (w *bitWriter) ue(v uint32) {
	n := uint(0)
	for (v+1)>>(n+1) != 0 {
		n++
	}
	w.u(0, n)
	w.u(v+1, n+1)
}

// unescape: the NAL unit without its emulation prevention bytes, at most most bytes of it (0: all).
func unescape(nal []byte, most int) []byte {
	out := make([]byte, 0, len(nal))
	z := 0
	for _, c := range nal {
		if z >= 2 && c == 3 {
			z = 0
			continue
		}
		if c == 0 {
			z++
		} else {
			z = 0
		}
		if out = append(out, c); len(out) == most {
			break
		}
	}
	return out
}

func escape(out, rbsp []byte) []byte {
	z := 0
	for _, c := range rbsp {
		if z >= 2 && c <= 3 {
			out = append(out, 3)
			z = 0
		}
		if c == 0 {
			z++
		} else {
			z = 0
		}
		out = append(out, c)
	}
	return out
}

// eachNAL calls f with the bounds of every NAL unit of an Annex B access unit, start code and the zeros
// around it left out.
func eachNAL(b []byte, f func(from, to int)) {
	from := -1
	for i := 0; i+2 < len(b); {
		if b[i+2] > 1 {
			i += 3
		} else if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			if from >= 0 {
				f(from, trimZeros(b, from, i))
			}
			i += 3
			from = i
		} else {
			i++
		}
	}
	if from >= 0 {
		f(from, trimZeros(b, from, len(b)))
	}
}

func trimZeros(b []byte, from, to int) int {
	for to > from && b[to-1] == 0 {
		to--
	}
	return to
}

func (n *unchanged) readSPS(nal []byte) {
	r := bitReader{b: unescape(nal, 0)}
	r.u(8)
	profile := r.u(8)
	r.u(16) // constraints, level
	r.ue()
	if profile != 66 {
		n.no("profile %d", profile)
		return
	}
	fn := uint(r.ue()) + 4
	poc := r.ue()
	if poc != 2 {
		n.no("picture order type %d", poc)
		return
	}
	refs := r.ue()
	r.u(1)
	mbs := uint64(r.ue()+1) * uint64(r.ue()+1)
	frames := r.u(1)
	if r.bad || refs != 1 || frames != 1 || fn > 16 || mbs > 1<<20 {
		n.no("a sequence with %d references, frame_num of %d bits, %d macroblocks, frames only %d", refs, fn, mbs, frames)
		return
	}
	n.sps, n.fnBits, n.mbs = true, fn, uint32(mbs)
}

func (n *unchanged) readPPS(nal []byte) {
	r := bitReader{b: unescape(nal, 0)}
	r.u(8)
	id := r.ue()
	r.ue()
	cabac, order, groups := r.u(1), r.u(1), r.ue()
	l0 := r.ue()
	r.ue()
	weighted := r.u(1)
	r.u(2)
	r.ue() // the two quantisers and the chroma offset are signed, and as long as unsigned ones
	r.ue()
	r.ue()
	deblock := r.u(1)
	r.u(1)
	redundant := r.u(1)
	if r.bad || cabac|order|weighted|redundant != 0 || groups != 0 || l0 != 0 {
		n.no("a picture parameter set with cabac %d, order fields %d, %d more slice groups, %d more references, weights %d, redundant pictures %d", cabac, order, groups, l0, weighted, redundant)
		return
	}
	n.pps, n.ppsID, n.deblock = true, id, deblock == 1
}

// readSlice: the slice's frame_num and where it lies in the unescaped bytes.
func (n *unchanged) readSlice(head []byte) (fn uint32, at uint) {
	r := bitReader{b: head}
	r.u(1)
	ref, typ := r.u(2), r.u(5)
	r.ue()
	st, id := r.ue()%5, r.ue()
	at = r.at
	fn = r.u(n.fnBits)
	switch {
	case ref == 0:
		n.no("a picture that is no reference")
	case id != n.ppsID:
		n.no("a second picture parameter set")
	case typ == nalSlice:
		n.ref = byte(ref)
		if st == 0 { // P; the I slice of an ordinary picture has no reference list
			if r.u(1) != 0 && r.ue() != 0 {
				n.no("a slice with more references")
			}
			if r.u(1) != 0 {
				n.no("a slice that orders its references")
			}
		} else if st != 2 {
			n.no("a slice of type %d", st)
		}
		if r.u(1) != 0 {
			n.no("a slice that marks references")
		}
	}
	if r.bad {
		n.no("a slice header that ends early")
	}
	return fn, at
}

// fix takes every access unit the encoder makes, in order, and gives it back as it must be sent. broken: the
// stream is no longer what the pictures put in rest on, and only a key frame mends it.
func (n *unchanged) fix(au []byte) (out []byte, broken bool) {
	n.aud = false
	hadWhy := n.why != ""
	type span struct {
		from, to int
		rbsp     []byte
	}
	var moved []span
	pictures := false
	eachNAL(au, func(from, to int) {
		nal := au[from:to]
		if len(nal) < 2 {
			return
		}
		switch t := nal[0] & 31; t {
		case 9:
			n.aud = true
		case nalSPS:
			n.sps = false
			n.readSPS(nal)
		case nalPPS:
			n.pps = false
			n.readPPS(nal)
		case nalSlice, nalIDR:
			if !n.sps || !n.pps {
				n.no("a slice before its parameter sets")
				return
			}
			fn, at := n.readSlice(unescape(nal[:min(len(nal), 64)], 0))
			pictures = true
			if t == nalIDR {
				n.shift = 0
			}
			mask := uint32(1)<<n.fnBits - 1
			n.last = (fn + n.shift) & mask
			if n.shift&mask != 0 {
				b := unescape(nal, 0)
				for i := uint(0); i < n.fnBits; i++ {
					p := at + i
					bit := byte(n.last >> (n.fnBits - 1 - i) & 1)
					b[p>>3] = b[p>>3]&^(1<<(7-p&7)) | bit<<(7-p&7)
				}
				moved = append(moved, span{from, to, b})
			}
		case 2, 3, 4, 14, 20:
			n.no("a NAL unit of type %d", t)
		}
	})
	n.have = pictures
	broken = n.shift != 0 && n.why != "" && !hadWhy
	if len(moved) == 0 {
		return au, broken
	}
	out = make([]byte, 0, len(au)+16)
	at := 0
	for _, m := range moved {
		out = append(out, au[at:m.from]...)
		out = escape(out, m.rbsp)
		at = m.to
	}
	return append(out, au[at:]...), broken
}

// picture: one access unit that repeats the last picture, nil when that cannot be said in this stream.
func (n *unchanged) picture() []byte {
	if !n.sps || !n.pps || !n.have || n.why != "" {
		return nil
	}
	n.shift++
	n.last = (n.last + 1) & (1<<n.fnBits - 1)
	ref := n.ref
	if ref == 0 {
		ref = 2 // no P picture yet
	}
	w := bitWriter{}
	w.u(uint32(ref)<<5|nalSlice, 8)
	w.ue(0) // first macroblock
	w.ue(5) // P, as is every slice of the picture
	w.ue(n.ppsID)
	w.u(n.last, n.fnBits)
	w.u(0, 3) // no other number of references, no other order, no marking
	w.ue(0)   // quantiser: the parameter set's
	if n.deblock {
		w.ue(1) // no deblocking
	}
	w.ue(n.mbs) // all skipped
	w.u(1, 1)
	out := make([]byte, 0, 32)
	if n.aud {
		out = append(out, 0, 0, 0, 1, 9, 0x30)
	}
	return escape(append(out, 0, 0, 0, 1), w.b)
}
