// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"math"
	"math/rand"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// photoPage: a made-up photo with the spectrum of a real one (each octave of detail half as strong as the one
// above it), a few objects with edges, and some grain.
func photoPage(w, h int, seed int64) *media.Frame {
	r := rand.New(rand.NewSource(seed))
	f := media.NewFrame(w, h)
	noise := func(w, h, coarse int, amp, fall float64) []float64 {
		out := make([]float64, w*h)
		for step := coarse; step >= 2; step /= 2 {
			gw, gh := w/step+3, h/step+3
			g := make([]float64, gw*gh)
			for i := range g {
				g[i] = r.Float64()*2 - 1
			}
			for y := 0; y < h; y++ {
				gy, fy := y/step, float64(y%step)/float64(step)
				fy = fy * fy * (3 - 2*fy)
				for x := 0; x < w; x++ {
					gx, fx := x/step, float64(x%step)/float64(step)
					fx = fx * fx * (3 - 2*fx)
					a := g[gy*gw+gx]*(1-fx) + g[gy*gw+gx+1]*fx
					b := g[(gy+1)*gw+gx]*(1-fx) + g[(gy+1)*gw+gx+1]*fx
					out[y*w+x] += amp * (a*(1-fy) + b*fy)
				}
			}
			amp *= fall
		}
		return out
	}
	y := noise(w, h, 512, 46, 0.74)
	u := noise(w/2, h/2, 256, 30, 0.4)
	v := noise(w/2, h/2, 256, 30, 0.4)
	for n := 0; n < 14; n++ { // things in front of the background
		cx, cy, rx, ry := r.Float64()*float64(w), r.Float64()*float64(h), 40+r.Float64()*float64(w)/7, 40+r.Float64()*float64(h)/5
		lift, du, dv := r.Float64()*90-45, r.Float64()*40-20, r.Float64()*40-20
		for j := max(0, int(cy-ry)); j < min(h, int(cy+ry)); j++ {
			for i := max(0, int(cx-rx)); i < min(w, int(cx+rx)); i++ {
				dx, dy := (float64(i)-cx)/rx, (float64(j)-cy)/ry
				if d := dx*dx + dy*dy; d < 1 {
					k := min(1, (1-d)*rx/3)
					y[j*w+i] += k * lift * (1 - dx*0.5 - dy*0.5)
					if i&1 == 0 && j&1 == 0 {
						u[j/2*(w/2)+i/2] += k * du
						v[j/2*(w/2)+i/2] += k * dv
					}
				}
			}
		}
	}
	put := func(dst []byte, src []float64, mid, grain float64) {
		for i, s := range src {
			dst[i] = byte(math.Max(16, math.Min(235, mid+s+r.NormFloat64()*grain)))
		}
	}
	put(f.Y, y, 120, 1.2)
	put(f.U, u, 128, 0.3)
	put(f.V, v, 128, 0.3)
	return f
}

// psnrIn: how near a and b are inside a box, in dB.
func psnrIn(a, b *media.Frame, x0, y0, x1, y1 int) float64 {
	p, q := media.NewFrame(x1-x0, y1-y0), media.NewFrame(x1-x0, y1-y0)
	for y := y0; y < y1; y++ {
		copy(p.Y[(y-y0)*p.StrideY:][:x1-x0], a.Y[y*a.StrideY+x0:])
		copy(q.Y[(y-y0)*q.StrideY:][:x1-x0], b.Y[y*b.StrideY+x0:])
	}
	return psnrY(p, q)
}
