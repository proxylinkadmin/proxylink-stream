// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import "math"

// ownRC is our rate control for Microsoft's encoder in Quality mode.
//
// Why: its CBR control lets any frame be as large as it likes (scene-cut
// P-frames up to 326 kB at 2.7 Mbit/s, QP 16-18; the first IDR 81 kB), and of
// its documented knobs the only one it reads between frames is the QP in
// Quality mode (AVEncVideoEncodeQP: 20/30/40 in, 20/30/40 out). So we pick
// each frame's QP ourselves.
//
// Model: a frame's size ~ c x 2^(-QP/6) (six QP steps halve it). c is
// measured after every frame. Before a frame it is predicted from the
// previous frame's c, from how much the picture moved (mean absolute luma
// difference, "mad"), and for a scene cut or a key frame from the largest
// intra-like c seen (K). A virtual buffer F holds the bytes not yet drained at
// the bitrate; a frame may use at most cap - F, cap = CapMs of the bitrate:
// that is the promise "no frame waits more than ~CapMs behind the ones
// before it at the line's rate". The QP falls by at most maxFall a frame.
type ownRC struct {
	capMs   int
	cutMAD  float64
	qpLo    int
	maxFall int
	// riskShare: the share of a cut's size a P-frame is allowed to risk.
	riskShare  float64
	startShare float64 // the first frame's share of the cap

	f       float64 // virtual buffer, bytes
	cPrev   float64 // c of the newest P-frame
	g       float64 // c per unit of mad for moving P-frames
	k       float64 // c of cuts and key frames (learnt: up fast, down slowly)
	rk      float64 // c of re-coding the standing picture finer (refinement)
	lastQP  int
	started bool
	bias    float64 // running mean of log2(actual/predicted) of P-frames
}

// rcFrame is what plan decided for one picture.
type rcFrame struct {
	qp     int
	cut    bool // treated as a scene cut or key frame
	target float64
	room   float64 // cap - F when planned
	mad    float64
	pred   float64 // predicted bytes at qp
}

func newOwnRC(capMs int, cutMAD float64) *ownRC {
	if capMs <= 0 {
		capMs = 100
	}
	if cutMAD <= 0 {
		cutMAD = 10
	}
	return &ownRC{capMs: capMs, cutMAD: cutMAD, qpLo: 18, maxFall: 4, riskShare: 0.25, startShare: 0.9,
		k: 40000 * 64, rk: 40000 * 64} // ~40 kB at QP 36 for a 1080p cut (measured); learnt from then on
}

func (r *ownRC) capBytes(bps int64) float64 { return float64(bps) * float64(r.capMs) / 8000 }

// qpFor: the QP at which c gives at most t bytes.
func qpFor(c, t float64) int {
	if t < 1 {
		t = 1
	}
	return int(math.Ceil(6 * math.Log2(c/t)))
}

// startQP: the QP for the session's first frame (a key frame), used as the
// encoder's static EncodeQP because a dynamic value set before the first
// frame is not read.
func (r *ownRC) startQP(bps int64) int {
	return clampQP(qpFor(r.k, r.capBytes(bps)*r.startShare), r.qpLo)
}

func clampQP(q, lo int) int {
	if q < lo {
		q = lo
	}
	if q > 51 {
		q = 51
	}
	return q
}

// predict: bytes of a frame at QP q. c: content (motion or intra) part;
// the refinement part prices re-coding the standing picture finer than the
// previous frame was (QP below lastQP): a test saw 40 kB frames with no motion
// at all after a cut at QP 47, as the QP came back down.
func (r *ownRC) predict(q int, c float64, cut bool) float64 {
	b := math.Exp2(-float64(q) / 6)
	s := c * b
	if !cut && r.started && q < r.lastQP {
		s += r.rk * (b - math.Exp2(-float64(r.lastQP)/6))
	}
	if !cut {
		s *= math.Exp2(r.bias)
	}
	return s
}

// plan decides the QP of the next picture. dt: seconds since the previous
// picture (its drain time); key: a key frame will be made.
func (r *ownRC) plan(mad, changed float64, dt float64, key bool, bps int64) rcFrame {
	rate := float64(bps) / 8 // bytes per second
	if dt < 0 {
		dt = 0
	}
	if dt > 0.25 {
		dt = 0.25
	}
	r.f -= rate * dt
	if r.f < 0 {
		r.f = 0
	}
	capB := r.capBytes(bps)
	room := capB - r.f
	// the share of one frame: the bitrate over the last gap (at least 1/30 s)
	share := rate * math.Max(dt, 1.0/30)
	// aim to keep the buffer near empty: spend the share, less half of what waits
	target := share - 0.5*r.f
	if target < share*0.25 {
		target = share * 0.25
	}
	cut := key || !r.started || mad > r.cutMAD || changed > 0.6
	if cut {
		// a cut or key frame may use most of the room: rare, and starving it
		// costs more picture than the delay it saves
		target = 0.9 * room
	}
	if target > room {
		target = room
	}
	var c float64
	if cut {
		c = r.k
		if r.g > 0 && r.g*(mad+0.3) > c {
			c = r.g * (mad + 0.3)
		}
	} else {
		c = r.cPrev
		if m := r.g * (mad + 0.3); m > c {
			c = m
		}
		// blocks that changed cost about what they would as intra
		if m := r.k * changed; m > c {
			c = m
		}
	}
	lo := r.qpLo
	if r.started && !cut {
		// the risk floor: motion that starts without a cut cannot be told
		// from the luma difference (mad 1-2, frames of 120-240 kB at QP
		// 16), so never go below the QP at which riskShare of a cut would
		// still fit the room.
		if fl := clampQP(qpFor(r.k*r.riskShare, room), r.qpLo); fl > lo {
			lo = fl
		}
		if fl := r.lastQP - r.maxFall; fl > lo {
			lo = fl
		}
	}
	q := 51
	for t := lo; t <= 51; t++ {
		ct := c
		if r.predict(t, ct, cut) <= target {
			q = t
			break
		}
	}
	return rcFrame{qp: q, cut: cut, target: target, room: room, mad: mad, pred: r.predict(q, c, cut)}
}

// learn moves an estimate toward a measurement: up fast, down slowly.
func learn(est, m float64) float64 {
	if est == 0 {
		return m
	}
	if m > est {
		return 0.5*est + 0.5*m
	}
	return 0.95*est + 0.05*m
}

// done records what the encoder made of a planned picture.
func (r *ownRC) done(p rcFrame, size, qp int) {
	if qp <= 0 {
		qp = p.qp
	}
	b := math.Exp2(-float64(qp) / 6)
	c := float64(size) / b
	r.f += float64(size)
	switch {
	case p.cut:
		// the 2^(-QP/6) model overstates c near QP 51 (headers, vectors):
		// learn the intra constant only from frames made at QP 44 or less
		if qp <= 44 {
			r.k = learn(r.k, c)
			r.rk = learn(r.rk, c)
		}
	default:
		if r.started && qp <= r.lastQP-2 && p.mad < 1 {
			// a refinement frame: what it cost beyond its content part
			d := b - math.Exp2(-float64(r.lastQP)/6)
			if x := (float64(size) - r.cPrev*b) / d; x > 0 && qp <= 44 {
				r.rk = learn(r.rk, x)
			}
		} else {
			r.cPrev = c
		}
		if p.mad > 0.5 && p.mad <= r.cutMAD {
			if m := c / (p.mad + 0.3); m > r.g {
				r.g = 0.5*r.g + 0.5*m
			} else {
				r.g = 0.95*r.g + 0.05*m
			}
		}
	}
	if !p.cut && p.pred > 0 && qp == p.qp {
		e := math.Log2((float64(size) + 300) / (p.pred + 300))
		r.bias = 0.9*r.bias + 0.1*e
		r.bias = math.Max(-3, math.Min(1, r.bias))
	}
	r.started = true
	r.lastQP = qp
}
