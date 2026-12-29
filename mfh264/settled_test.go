// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// The rate control with a made-up encoder whose pictures cost what the model says: from a coarse first picture
// the repeats get finer until settled says so, and going on for five more seconds makes none finer. A higher
// rate unsettles it when there is something to gain.
func TestSettledIsAsFineAsItGets(t *testing.T) {
	for _, bps := range []int64{300_000, 1_000_000, 2_000_000, 4_000_000, 8_000_000} {
		for _, k := range []float64{40000 * 64, 160000 * 64} {
			rc := newOwnRC(100, 10)
			rc.k = k
			var s settling
			give := func(mad float64, key bool, rate int64) (int, bool) {
				p := rc.plan(mad, 0, 1.0/30, key, rate)
				size := 300
				if p.cut {
					size = int(k / 2 * pow2(-p.qp))
				} else if rc.lastQP > p.qp {
					size += int(rc.rk / 3 * (pow2(-p.qp) - pow2(-rc.lastQP)))
				}
				rc.done(p, size, p.qp)
				return p.qp, s.made(rc, p.qp, rate, true, time.Time{})
			}
			first, ok := give(0, true, bps)
			n, qp := 0, first
			for ; !ok; n++ {
				if n > 300 {
					t.Fatalf("%d bit/s: never settled, quantiser %d", bps, qp)
				}
				qp, ok = give(0, false, bps)
			}
			settledAt := qp
			for i := 0; i < 150; i++ {
				if qp, _ = give(0, false, bps); qp < settledAt-1 {
					t.Fatalf("%d bit/s: settled at %d, and %d repeats later it was %d", bps, settledAt, i+1, qp)
				}
			}
			t.Logf("%d bit/s, k %.0f: first %d, settled at %d after %d repeats, finest %d", bps, k, first, settledAt, n, rc.finest(bps))
			if settledAt > rc.qpLo && s.settled(rc, 4*bps) {
				t.Fatalf("%d bit/s: settled at %d, and at four times the rate too", bps, settledAt)
			}
		}
	}
	var s settling
	for i := 0; i < 40; i++ {
		if s.made(nil, 30, 1e6, true, time.Time{}) {
			t.Fatal("settled under Windows' own rate control")
		}
	}
}

func pow2(q int) float64 { return math.Exp2(float64(q) / 6) }

// A still screen: the quantiser is the finest already when a small change comes. That picture is settled, so
// the loop does not repeat it at every turn, but it goes in touchUps times more, and then the encoder rests.
func TestASmallChangeIsTouchedUp(t *testing.T) {
	const bps = 7_200_000
	rc := newOwnRC(100, 10)
	rc.k = 40000 * 8
	var s settling
	at := time.Unix(1000, 0)
	if fine := rc.finest(bps); fine != rc.qpLo || !s.made(rc, fine, bps, false, at) {
		t.Fatalf("not the case meant: the finest is %d", fine)
	}
	// run: the loop asks 15 times a second and encodes when it is told to; change: every so often something new
	run := func(secs int, change time.Duration) (went []string) {
		began, last := at, at
		for i := 1; i <= 15*secs; i++ {
			at = began.Add(time.Duration(i) * time.Second / 15)
			switch {
			case change > 0 && at.Sub(last) >= change:
				last = at
				s.made(rc, rc.qpLo, bps, false, at)
				went = append(went, "new")
			case s.touchUp(at):
				if !s.made(rc, rc.qpLo, bps, true, at) {
					t.Fatal("a touch-up unsettled the picture")
				}
				went = append(went, fmt.Sprintf("%.1f", at.Sub(began).Seconds()))
			}
		}
		return went
	}
	if got := fmt.Sprint(run(60, 0)); got != "[0.6 1.2 1.8 2.4 3.0 3.6 4.2 4.8]" {
		t.Fatalf("after one change: %s", got)
	}
	for _, x := range run(20, 530*time.Millisecond) {
		if x != "new" {
			t.Fatal("a blinking caret is touched up between its own pictures")
		}
	}
	if n := len(run(60, 0)); n != touchUps {
		t.Fatalf("%d touch-ups after the caret stopped", n)
	}
}
