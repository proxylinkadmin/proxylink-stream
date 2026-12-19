// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"math"
	"testing"
)

// A synthetic encoder: size = c x 2^(-QP/6), c by kind of picture.
func TestOwnRCKeepsFramesUnderTheCapAndSpendsTheRate(t *testing.T) {
	const bps = 2_700_000
	r := newOwnRC(100, 10)
	capB := r.capBytes(bps)
	type pic struct {
		mad float64
		c   float64
	}
	var seq []pic
	for i := 0; i < 900; i++ {
		switch {
		case i%150 == 0: // a scene cut
			seq = append(seq, pic{25, 2.4e6})
		case i%150 < 60: // quiet
			seq = append(seq, pic{0.6, 2.0e4})
		case i%150 < 62: // motion starts without a cut (mad 1-2, very large at QP 16)
			seq = append(seq, pic{1.8, 1.2e6})
		default:
			seq = append(seq, pic{1.5, 4.0e5})
		}
	}
	var total float64
	worst := 0.0
	over := 0
	for i, p := range seq {
		pl := r.plan(p.mad, 0, 1.0/20, i == 0, bps)
		size := p.c * math.Exp2(-float64(pl.qp)/6)
		if size > capB {
			over++
		}
		worst = math.Max(worst, size)
		total += size
		r.done(pl, int(size), pl.qp)
	}
	mean := total * 8 / (float64(len(seq)) / 20)
	t.Logf("cap %.0f worst %.0f over %d mean %.0f bit/s", capB, worst, over, mean)
	if worst > 2.5*capB {
		t.Fatalf("worst frame %.0f bytes, over twice the cap %.0f", worst, capB)
	}
	if over > len(seq)/50 {
		t.Fatalf("%d frames over the cap", over)
	}
	if mean > bps*1.1 {
		t.Fatalf("mean %.0f bit/s over the rate", mean)
	}
}
