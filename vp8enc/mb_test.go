// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"math/rand"
	"reflect"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// What the vector code gives is what the Go code gives, level for level and pixel for pixel, also at the ends
// of the numbers: black on white, noise, single pixels, at every quantiser.
func TestTheFastMacroblockIsTheGoOne(t *testing.T) {
	if !fastMB {
		t.Skip("this processor has no AVX2")
	}
	defer func() { fastMB = true }()
	r := rand.New(rand.NewSource(5))
	mk := func() *Encoder { return mustNew(t, media.EncoderConfig{W: 64, H: 64, FPS: 30, BitrateBps: 1_000_000}) }
	a, b := mk(), mk()
	fill := func(p []byte, how int) {
		for i := range p {
			switch how {
			case 0:
				p[i] = byte(r.Intn(256))
			case 1:
				p[i] = byte(r.Intn(2) * 255)
			case 2:
				p[i] = 255
			case 3:
				p[i] = 0
			case 4:
				p[i] = byte(100 + r.Intn(9))
			case 5:
				p[i] = byte((i + i/64) % 2 * 255)
			case 6:
				p[i] = byte(i / 2 % 2 * 255)
			}
		}
	}
	var s1, s2 scratch
	for n := 0; n < 20000; n++ {
		how := r.Intn(7)
		for i, p := range [][]byte{a.srcY, a.srcU, a.srcV} {
			fill(p, how)
			copy([][]byte{b.srcY, b.srcU, b.srcV}[i], p)
		}
		how = r.Intn(7)
		for i, p := range [][]byte{a.recY, a.recU, a.recV} {
			fill(p, how)
			copy([][]byte{b.recY, b.recU, b.recV}[i], p)
		}
		q, intra, x, y := r.Intn(128), n%3 == 0, r.Intn(4), r.Intn(4)
		fastMB = true
		a.codeMB(x, y, intra, &quants[q], &s1)
		fastMB = false
		b.codeMB(x, y, intra, &quants[q], &s2)
		mi := y*4 + x
		if a.mbs[mi] != b.mbs[mi] || !reflect.DeepEqual(a.recY, b.recY) || !reflect.DeepEqual(a.recU, b.recU) || !reflect.DeepEqual(a.recV, b.recV) {
			t.Fatalf("%d: quantiser %d intra %v: other pixels (%x, %x)", n, q, intra, a.mbs[mi].nz, b.mbs[mi].nz)
		}
		for k := 0; k < 25; k++ {
			ea, eb := a.eobs[mi*25+k], b.eobs[mi*25+k]
			first := 0
			if k < 16 {
				first = 1
			}
			if ea != eb || ea != 0 && !reflect.DeepEqual(a.levels[mi*400+k*16+first:mi*400+k*16+int(ea)], b.levels[mi*400+k*16+first:mi*400+k*16+int(eb)]) {
				t.Fatalf("%d: quantiser %d intra %v: block %d: other levels", n, q, intra, k)
			}
		}
	}
}

func TestTheHalfStepIsTheGoOne(t *testing.T) {
	if !fastMB {
		t.Skip("this processor has no AVX2")
	}
	defer func() { fastMB = true }()
	r := rand.New(rand.NewSource(6))
	e := mustNew(t, media.EncoderConfig{W: 96, H: 80, FPS: 30, BitrateBps: 1_000_000})
	ref, a, b := make([]byte, len(e.recU)), make([]byte, len(e.recU)), make([]byte, len(e.recU))
	for n := 0; n < 20000; n++ {
		for i := range ref {
			ref[i] = byte(r.Intn(256))
			if n%2 == 0 {
				ref[i] = byte(r.Intn(2) * 255)
			}
		}
		cy, cx, down := r.Intn(32), r.Intn(40), r.Intn(2) == 0
		across := !down || r.Intn(2) == 0
		fastMB = true
		e.between(a, 0, ref, cy, cx, down, across)
		fastMB = false
		e.between(b, 0, ref, cy, cx, down, across)
		if string(a) != string(b) {
			t.Fatalf("%d,%d down %v across %v: other pixels", cy, cx, down, across)
		}
	}
}
