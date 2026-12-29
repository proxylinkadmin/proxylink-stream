// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"encoding/binary"
	"sync"
)

// A smaller picture of a large screen.
//
// The software encoder's time follows the number of pixels, so a PC with a large screen and a small
// processor shows a few pictures a second (a 2736x1824 laptop of 2016: 5). The picture is then made
// smaller while it is converted, by one of three steps and never by any number in between: 3/4, 2/3 and
// 1/2 keep letters even, because the same few weights come back every 2, 3 or 4 pixels.

var steps = [...][2]int{{3, 4}, {2, 3}, {1, 2}}

// FitPixels: the size of the picture for a screen of w x h when it may have at most maxPixels: the
// largest of 3/4, 2/3 and 1/2 of the screen that fits, 1/2 when none does, both sides even. maxPixels
// 0, or a screen that fits as it is: the screen's own size (rounded down to even, as NewFrame does).
func FitPixels(w, h, maxPixels int) (pw, ph int) {
	pw, ph = w&^1, h&^1
	if maxPixels <= 0 || pw*ph <= maxPixels || w < 8 || h < 8 {
		return pw, ph
	}
	for _, s := range steps {
		pw, ph = w*s[0]/s[1]&^1, h*s[0]/s[1]&^1
		if pw*ph <= maxPixels {
			break
		}
	}
	return pw, ph
}

// Scaler converts a screen's picture into a smaller Frame. It keeps its tables between pictures of one
// size. One goroutine calls it.
type Scaler struct {
	sw, sh, dw, dh int
	x, y           []tap
	rows           [][]byte // for each worker: two rows of the small picture and one of the screen
}

// tap: an output pixel is the mean of input pixels i and i+1, weighted 16-w and w.
type tap struct {
	i int
	w uint32
}

// taps: where the centre of each of n output pixels lies among m input pixels (n < m, m >= 2).
func taps(n, m int) []tap {
	t := make([]tap, n)
	for k := range t {
		// the centre, in 1/16 of an input pixel, from the centre of input pixel 0
		c := (16*(2*k+1)*m/n - 16) / 2
		c = min(max(c, 0), 16*(m-1))
		i := min(c/16, m-2)
		t[k] = tap{i, uint32(c - 16*i)}
	}
	return t
}

// Convert fills dst, which must be smaller than src on both sides (FitPixels), on up to `workers`
// goroutines. The bytes do not depend on the number of workers.
func (s *Scaler) Convert(dst *Frame, src *BGRA, workers int) {
	if s.sw != src.W || s.sh != src.H || s.dw != dst.W || s.dh != dst.H {
		s.sw, s.sh, s.dw, s.dh = src.W, src.H, dst.W, dst.H
		s.x, s.y, s.rows = taps(dst.W, src.W), taps(dst.H, src.H), nil
	}
	dst.Captured, dst.FullW, dst.FullH = src.Captured, src.W, src.H
	pairs := dst.H / 2
	workers = max(1, min(workers, pairs))
	for len(s.rows) < 3*workers {
		s.rows = append(s.rows, make([]byte, dst.W*4), make([]byte, dst.W*4), make([]byte, src.W*4))
	}
	half := src.W == 2*dst.W && src.H == 2*dst.H
	band := func(n int) {
		r0, r1, tmp := s.rows[3*n], s.rows[3*n+1], s.rows[3*n+2]
		for p := pairs * n / workers; p < pairs*(n+1)/workers; p++ {
			if half {
				halfRow(r0, src, 4*p)
				halfRow(r1, src, 4*p+2)
			} else {
				s.row(r0, tmp, src, 2*p)
				s.row(r1, tmp, src, 2*p+1)
			}
			y0, y1, c := 2*p*dst.StrideY, (2*p+1)*dst.StrideY, p*dst.StrideC
			convertPair(dst.Y[y0:y0+dst.W], dst.Y[y1:y1+dst.W], dst.U[c:c+dst.W/2], dst.V[c:c+dst.W/2], r0, r1)
		}
	}
	var wg sync.WaitGroup
	for n := 1; n < workers; n++ {
		wg.Add(1)
		go func() { defer wg.Done(); band(n) }()
	}
	band(0)
	wg.Wait()
}

// halfRow: every pixel is the mean of 2x2 pixels of the rows y and y+1.
func halfRow(out []byte, src *BGRA, y int) {
	w := len(out) / 4
	a := src.Pix[y*src.Stride : y*src.Stride+w*8]
	b := src.Pix[(y+1)*src.Stride : (y+1)*src.Stride+w*8]
	for x := 0; x < w; x++ {
		p, q := binary.LittleEndian.Uint64(a[x*8:x*8+8]), binary.LittleEndian.Uint64(b[x*8:x*8+8])
		// four bytes of two pixels at a time, 16 bits apart
		e := p&0x00ff00ff00ff00ff + q&0x00ff00ff00ff00ff
		o := p>>8&0x00ff00ff00ff00ff + q>>8&0x00ff00ff00ff00ff
		rb := (uint32(e) + uint32(e>>32) + 0x20002) >> 2 & maskRB
		ag := (uint32(o) + uint32(o>>32) + 0x20002) >> 2 & maskRB
		binary.LittleEndian.PutUint32(out[x*4:x*4+4], rb|ag<<8)
	}
}

// row: output row y by the tables: first the two input rows into one (tmp, a whole input row), then its
// pixels. Each step rounds, so a value may be one off.
func (s *Scaler) row(out, tmp []byte, src *BGRA, y int) {
	t := s.y[y]
	n := src.W * 4
	a := src.Pix[t.i*src.Stride : t.i*src.Stride+n]
	b := src.Pix[(t.i+1)*src.Stride : (t.i+1)*src.Stride+n]
	wb := uint64(t.w)
	wa := 16 - wb
	const m = 0x00ff00ff00ff00ff
	k := 0
	for ; k+8 <= n; k += 8 { // two pixels at a time, every byte in 16 bits of its own
		p, q := binary.LittleEndian.Uint64(a[k:k+8]), binary.LittleEndian.Uint64(b[k:k+8])
		e := (p&m*wa + q&m*wb + 0x0008000800080008) >> 4 & m
		o := (p>>8&m*wa + q>>8&m*wb + 0x0008000800080008) >> 4 & m
		binary.LittleEndian.PutUint64(tmp[k:k+8], e|o<<8)
	}
	for ; k < n; k++ { // the last pixel of an odd row
		tmp[k] = byte((uint64(a[k])*wa + uint64(b[k])*wb + 8) >> 4)
	}
	for x, h := range s.x[:len(out)/4] {
		p := binary.LittleEndian.Uint64(tmp[h.i*4 : h.i*4+8])
		p0, p1 := uint32(p), uint32(p>>32)
		rb := (p0&maskRB*(16-h.w) + p1&maskRB*h.w + 0x80008) >> 4 & maskRB
		g := (p0>>8&255*(16-h.w) + p1>>8&255*h.w + 8) >> 4
		binary.LittleEndian.PutUint32(out[x*4:x*4+4], rb|g<<8)
	}
}
