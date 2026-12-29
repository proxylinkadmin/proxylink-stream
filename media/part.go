// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package media

import (
	"bytes"
	"sync"
)

// Rect is a part of a picture, in pixels; X1 and Y1 are just outside of it.
type Rect struct{ X0, Y0, X1, Y1 int }

// manyPixels: a part with fewer is converted on the calling goroutine; starting others costs more.
const manyPixels = 640 * 360

// ConvertChanged converts only the given parts of src into dst, which holds the picture before it, on up to
// `workers` goroutines. dst must be src's size rounded down to even. It returns the pixels converted.
// Parts may overlap and may reach outside the picture.
func ConvertChanged(dst *Frame, src *BGRA, parts []Rect, workers int) (pixels int) {
	dst.Captured = src.Captured
	w, h := min(dst.W, src.W&^1), min(dst.H, src.H&^1)
	for _, r := range parts {
		// a chroma sample is made of 2x2 pixels: whole blocks
		x0, y0 := max(r.X0, 0)&^1, max(r.Y0, 0)&^1
		x1, y1 := min((r.X1+1)&^1, w), min((r.Y1+1)&^1, h)
		if x0 >= x1 || y0 >= y1 {
			continue
		}
		n := (x1 - x0) * (y1 - y0)
		pixels += n
		from, pairs := y0/2, (y1-y0)/2
		k := min(workers, pairs)
		if n < manyPixels || k <= 1 {
			convertPart(dst, src, x0, x1, from, from+pairs)
			continue
		}
		var wg sync.WaitGroup
		for i := 0; i < k; i++ {
			a, b := from+pairs*i/k, from+pairs*(i+1)/k
			wg.Add(1)
			go func() { defer wg.Done(); convertPart(dst, src, x0, x1, a, b) }()
		}
		wg.Wait()
	}
	return pixels
}

// checkRows: Repair looks at bands of so many pairs of rows.
const checkRows = 8

// Repair compares dst with a conversion of all of src and puts right what differs. It returns the pairs of rows
// that were wrong. known: parts that were converted from this very src and are not looked at again. src.Entire
// must be true.
func Repair(dst *Frame, src *BGRA, known []Rect, workers int) (wrong int) {
	w, h := min(dst.W, src.W&^1), min(dst.H, src.H&^1)
	if w <= 0 || h <= 0 {
		return 0
	}
	bands := (h/2 + checkRows - 1) / checkRows
	k := max(1, min(workers, bands))
	if k == 1 {
		return repairBands(dst, src, known, w, h/2, 0, bands)
	}
	bad := make([]int, k)
	var wg sync.WaitGroup
	for i := range bad {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bad[i] = repairBands(dst, src, known, w, h/2, bands*i/k, bands*(i+1)/k)
		}()
	}
	wg.Wait()
	for _, n := range bad {
		wrong += n
	}
	return wrong
}

func repairBands(dst *Frame, src *BGRA, known []Rect, w, pairs, from, to int) (wrong int) {
	row := make([]byte, 3*w)
	for b := from; b < to; b++ {
		p0, p1 := b*checkRows, min((b+1)*checkRows, pairs)
		// the widest known part that covers the band from top to bottom
		x0, x1 := 0, 0
		for _, r := range known {
			if max(r.Y0, 0)&^1 <= 2*p0 && (r.Y1+1)&^1 >= 2*p1 {
				if a, z := max(r.X0, 0)&^1, min((r.X1+1)&^1, w); z-a > x1-x0 {
					x0, x1 = a, z
				}
			}
		}
		for p := p0; p < p1; p++ {
			l, r := repairPair(dst, src, p, 0, x0, row), repairPair(dst, src, p, x1, w, row)
			if l || r {
				wrong++
			}
		}
	}
	return wrong
}

// repairPair: the pixels [x0, x1) of the pair of rows p. row holds 3 bytes for each of them.
func repairPair(dst *Frame, src *BGRA, p, x0, x1 int, row []byte) (wrong bool) {
	n := x1 - x0
	if n <= 0 {
		return false
	}
	o0 := 2*p*src.Stride + 4*x0
	o1 := o0 + src.Stride
	y0, y1, u, v := row[:n:n], row[n:2*n:2*n], row[2*n:2*n+n/2:2*n+n/2], row[2*n+n/2:3*n:3*n]
	convertPair(y0, y1, u, v, src.Pix[o0:o0+4*n:o0+4*n], src.Pix[o1:o1+4*n:o1+4*n])
	at, c := 2*p*dst.StrideY+x0, p*dst.StrideC+x0/2
	put := func(d, s []byte) {
		if !bytes.Equal(d[:len(s)], s) {
			copy(d, s)
			wrong = true
		}
	}
	put(dst.Y[at:], y0)
	put(dst.Y[at+dst.StrideY:], y1)
	put(dst.U[c:], u)
	put(dst.V[c:], v)
	return wrong
}

// SamePicture: the two frames show the same, to the byte.
func SamePicture(a, b *Frame) bool {
	return a.W == b.W && a.H == b.H && bytes.Equal(a.Y, b.Y) && bytes.Equal(a.U, b.U) && bytes.Equal(a.V, b.V)
}

// Converted counts how the screen's pictures became frames, for the session's counters.
type Converted struct {
	Parts      uint64  `json:"parts"`      // only what changed was converted
	Wholes     uint64  `json:"wholes"`     // the whole picture was
	PartPct    float64 `json:"part_pct"`   // of the Parts: the share of the picture that was converted, on average
	Checks     uint64  `json:"checks"`     // the rest of a Part was compared with the whole screen
	Mismatches uint64  `json:"mismatches"` // and was not the same: Windows had not named all that changed. Repaired. Must be 0
	WrongRows  uint64  `json:"wrong_rows"` // so many pairs of rows in all of these
}
