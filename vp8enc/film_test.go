// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"fmt"
	"math"
	"math/rand"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// playInto draws picture n of a made-up film into the box: a pattern that drifts by odd and even steps, things
// that move over it, grain, and a cut now and then.
func playInto(f *media.Frame, b box, n int, r *rand.Rand) {
	cut := n / 17
	dx, dy := float64(n)*(1.7+float64(cut%3)), float64(n)*(float64(cut%4)-1.3)
	for y := b.y0; y < b.y1; y++ {
		for x := b.x0; x < b.x1; x++ {
			u, v := float64(x)+dx, float64(y)+dy
			p := 110 + 45*math.Sin(u/11+float64(cut)) + 40*math.Sin(v/7+u/23) + float64(r.Intn(5))
			if ox, oy := x-b.x0-n*5%200, y-b.y0-60+n%30; ox > 0 && ox < 50 && oy > 0 && oy < 40 {
				p = 220 - float64(ox)
			}
			f.Y[y*f.StrideY+x] = byte(p)
		}
	}
	for y := b.y0 / 2; y < b.y1/2; y++ {
		for x := b.x0 / 2; x < b.x1/2; x++ {
			u, v := float64(x)+dx/2, float64(y)+dy/2
			f.U[y*f.StrideC+x] = byte(128 + 50*math.Sin(u/9))
			f.V[y*f.StrideC+x] = byte(128 + 50*math.Cos(v/8+u/31))
		}
	}
}

// The proof for the film: whatever it does, also at the picture's edges, beside a scroll, over a key frame and
// a pause, both of ffmpeg's decoders give the encoder's own pictures, byte for byte.
func TestTheFilmIsBitExactWithFFmpeg(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg: the film is NOT verified in this run")
	}
	for _, c := range []struct {
		w, h       int
		film, pane box
		workers    int
		fast       bool
	}{
		{640, 360, box{0, 0, 640, 360}, box{}, 1, true},
		{640, 360, box{0, 0, 640, 360}, box{}, 2, false},
		{640, 360, box{334, 38, 638, 250}, box{0, 0, 300, 360}, 4, true},
		{642, 358, box{0, 0, 330, 358}, box{340, 0, 642, 358}, 3, true},
		{1280, 720, box{100, 100, 900, 600}, box{}, 4, true},
	} {
		t.Run(fmt.Sprintf("%dx%d %v %v", c.w, c.h, c.film, c.pane), func(t *testing.T) {
			if c.fast && !fastMB {
				t.Skip("no AVX2")
			}
			defer func(was bool) { fastMB = was }(fastMB)
			fastMB = c.fast
			rnd := rand.New(rand.NewSource(3))
			back, page := textPage(c.w, c.h, 4), textPage(c.w, 6000, 3)
			r := newRun(t, c.w, c.h, 2_500_000, c.workers)
			vectors, odd, both := 0, 0, 0
			off := 100
			for n := 0; n < 70; n++ {
				f := cloneFrame(back)
				if c.pane.x1 > 0 {
					off += []int{0, 40, 7, 230, 0, 60}[n/8%6]
					shown(f, page, c.pane, off)
				}
				at := n
				if n > 40 && n < 50 {
					at = 40 // a pause
				}
				playInto(f, c.film, at, rnd)
				if n == 33 {
					r.e.RequestKeyFrame()
				}
				r.put(t, f, tick)
				seen := map[vec]bool{}
				for i, v := range r.e.mv.mvs {
					if v != (vec{}) && !r.e.mbs[i].intra {
						vectors++
						seen[v] = true
						if (v.x|v.y)&1 != 0 {
							odd++
						}
					}
				}
				if r.e.mv.dy != 0 && len(seen) > 3 {
					both++
				}
			}
			if vectors < 200 || odd < 50 {
				t.Fatalf("only %d vectors, %d odd: nothing is proven", vectors, odd)
			}
			if c.pane.x1 > 0 && both < 5 {
				t.Fatalf("only %d pictures with a film and a scroll", both)
			}
			checkAgainstFFmpeg(t, c.w, c.h, r.frames, r.recons)
		})
	}
}

// The same bytes however the rows are shared out.
func TestTheFilmDoesNotDependOnTheWorkers(t *testing.T) {
	var want [][]byte
	for _, workers := range []int{1, 2, 3, 8} {
		rnd := rand.New(rand.NewSource(3))
		back := textPage(640, 360, 4)
		r := newRun(t, 640, 360, 2_000_000, workers)
		for n := 0; n < 40; n++ {
			f := cloneFrame(back)
			playInto(f, box{50, 50, 600, 330}, n, rnd)
			r.put(t, f, tick)
		}
		if want == nil {
			want = r.frames
			continue
		}
		if len(want) != len(r.frames) {
			t.Fatalf("%d workers: %d pictures, not %d", workers, len(r.frames), len(want))
		}
		for i := range want {
			if string(want[i]) != string(r.frames[i]) {
				t.Fatalf("%d workers: picture %d differs", workers, i)
			}
		}
	}
}

// It starts within some pictures, and when it stops the picture is refined as soon as any other.
func TestAFilmStartsAndStops(t *testing.T) {
	rnd := rand.New(rand.NewSource(3))
	back := textPage(640, 360, 4)
	r := newRun(t, 640, 360, 2_000_000, 2)
	var f *media.Frame
	for round := 0; round < 3; round++ {
		films := 0
		for n := 0; n < 20; n++ {
			f = cloneFrame(back)
			playInto(f, box{100, 100, 500, 300}, n, rnd)
			r.put(t, f, tick)
			if r.e.segQ != nil {
				films++
			}
		}
		if films < 15 {
			t.Fatalf("round %d: only %d of 20 pictures were taken for a film", round, films)
		}
		for n := 0; n < 45; n++ {
			r.put(t, f, 33*1e6)
		}
		if !r.e.sharp() {
			t.Fatalf("round %d: not sharp 1.5 s after the film stopped", round)
		}
	}
}
