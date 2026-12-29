// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Films, scrolls, key frames in parts and repairs from golden in one stream: both of ffmpeg's decoders give the
// encoder's own pictures, and the bytes do not depend on the workers or on the vector code.
func TestAFilmBesideAMosaicIsBitExact(t *testing.T) {
	defer func(was bool) { fastMB = was }(fastMB)
	fast := fastMB
	const w, h = 962, 538
	for _, bps := range []int{500_000, 3_000_000} {
		var want [][]byte
		for _, c := range []struct {
			workers int
			fast    bool
		}{{1, fast}, {4, fast}, {3, false}} {
			fastMB = c.fast
			rnd := rand.New(rand.NewSource(5))
			back, page := textPage(w, h, 4), textPage(w, 6000, 3)
			r := sharpRun(t, w, h, bps, c.workers)
			segs, repairs, parts, beside, off := 0, 0, 0, 0, 100
			for n := 0; n < 110; n++ {
				f := cloneFrame(back)
				if n%40 > 25 {
					off += 23
				}
				shown(f, page, box{500, 0, w, h}, off)
				if n%50 < 42 {
					playInto(f, box{35, 41, 420, 300}, n, rnd)
				}
				switch n % 37 {
				case 12:
					r.e.SetFocus(rnd.Intn(w), rnd.Intn(h))
					r.e.RequestKeyFrame()
				case 30: // no picture was lost: the decoder has them all
					r.e.RequestRepair(r.e.Number())
				}
				ef := r.put(t, f, tick)
				if ef == nil {
					continue
				}
				if ef.Key && !r.e.LastKeyPlan().Whole {
					parts++
				}
				if ef.Repair {
					repairs++
				}
				if r.e.segQ != nil {
					segs++
					if m := r.e.mv; m.segs[2] != restQ && m.segs[2] != m.segs[1] {
						beside++
					}
				}
			}
			t.Logf("%d bit/s, %+v: %d pictures, %d with segments (%d sharpen beside it), %d key frames in parts, %d repairs", bps, c, len(r.frames), segs, beside, parts, repairs)
			if segs < 20 || repairs < 2 || bps < 1_000_000 && (parts < 2 || beside < 5) {
				t.Fatal("this proves nothing")
			}
			if want == nil {
				want = r.frames
				if haveFFmpeg() {
					checkAgainstFFmpeg(t, w, h, r.frames, r.recons)
				} else {
					t.Log("no /usr/bin/ffmpeg: the pictures are NOT verified in this run")
				}
				continue
			}
			if len(want) != len(r.frames) {
				t.Fatalf("%+v: %d pictures, not %d", c, len(r.frames), len(want))
			}
			for i := range want {
				if !bytes.Equal(want[i], r.frames[i]) {
					t.Fatalf("%+v: picture %d differs", c, i)
				}
			}
		}
	}
}

// The page beside a film gets sharp while the film plays, on a line the film alone would fill.
func TestAPageBesideAFilmGetsSharp(t *testing.T) {
	const w, h = 1920, 1080
	for _, c := range []struct {
		bps  int
		film box
		by   float64 // seconds
	}{{4_000_000, box{0, 0, 1280, 720}, 4}, {1_000_000, box{0, 0, 640, 360}, 14}, {1_000_000, box{0, 0, 320, 180}, 6}} {
		t.Run(fmt.Sprint(c.bps, c.film), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(5))
			page := textPage(w, h, 7)
			r := sharpRun(t, w, h, c.bps*9/10, 2)
			first, db := 0.0, 0.0
			for n := 0; n < 15*20; n++ {
				f := cloneFrame(page)
				playInto(f, c.film, n, rnd)
				r.put(t, f, 66*time.Millisecond)
				r.frames, r.recons = nil, nil
				if n%5 == 4 {
					if db = psnrIn(f, r.e.Recon(), 0, 720, w, h); first == 0 {
						first = db
					}
					if db >= 35 {
						s := float64(n+1) * 0.066
						t.Logf("%.1f dB at first, 35 dB after %.1f s", first, s)
						if s > c.by {
							t.Errorf("that is later than %.0f s", c.by)
						}
						return
					}
				}
			}
			t.Errorf("%.1f dB at first and %.1f dB after 20 s", first, db)
		})
	}
}

// What a scroll or a new page left coarse gets sharp although something beside it goes on moving, also when that is
// more than the line takes. Without waits() the noise and the jumps never let it; without the share
// counted over time not at 1 Mbit/s.
func TestTextBesideWhatGoesOnMoving(t *testing.T) {
	const w, h = 1280, 720
	page, pane := textPage(w, 9000, 7), textPage(w, 3*h, 9)
	for _, c := range []struct {
		name string
		bps  int
		by   float64 // seconds to 35 dB
	}{{"film", 1_000_000, 8}, {"noise", 4_000_000, 8}, {"noise", 1_000_000, 12}, {"jumps", 4_000_000, 8}, {"jumps", 1_000_000, 12}} {
		t.Run(fmt.Sprintf("%s/%d", c.name, c.bps), func(t *testing.T) {
			t.Parallel()
			r := sharpRun(t, w, h, c.bps*9/10, 1)
			rnd := rand.New(rand.NewSource(5))
			sent, off := 0.0, 0
			put := func(f *media.Frame) {
				if sent = max(0, sent-float64(c.bps)/15); sent > float64(c.bps)*0.12 { // the line is full
					r.at = r.at.Add(tick)
					return
				}
				if ef := r.put(t, f, tick); ef != nil {
					sent += float64(len(ef.Data) * 8)
				}
				r.frames, r.recons = nil, nil
			}
			still := media.NewFrame(w, h)
			for i := 0; i < 30; i++ {
				off += 300 + i%7 // more than a vector can say
				still = media.NewFrame(w, h)
				shown(still, page, box{0, 0, w, h}, off%7000)
				put(still)
			}
			for i := 0; ; i++ {
				f := cloneFrame(still)
				switch c.name {
				case "film":
					playInto(f, box{800, 20, 1260, 280}, i, rnd)
				case "noise":
					for y := 20; y < 280; y++ {
						rnd.Read(f.Y[y*f.StrideY+800:][:460])
					}
				case "jumps":
					shown(f, pane, box{640, 0, w, h}, i*300%1400)
				}
				put(f)
				s := float64(i) * tick.Seconds()
				if db := psnrIn(f, r.e.Recon(), 0, 500, 400, h); db >= 35 {
					t.Logf("35 dB after %.1f s", s)
					return
				} else if s > c.by {
					t.Fatalf("%.1f dB after %.0f s", db, s)
				}
			}
		})
	}
}
