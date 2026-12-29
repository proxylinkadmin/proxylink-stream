// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"bytes"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// textPage is a tall made-up page: lines of dark marks on white, some coloured, now and then an empty
// stretch. No two lines of text are equal.
func textPage(w, h int, seed int64) *media.Frame {
	r := rand.New(rand.NewSource(seed))
	f := media.NewFrame(w, h)
	for i := range f.Y {
		f.Y[i] = 235
	}
	for y := 6; y+12 < h; y += 20 {
		if r.Intn(9) == 0 {
			continue
		}
		u, v := byte(128), byte(128)
		if r.Intn(4) == 0 {
			u, v = byte(60+r.Intn(140)), byte(60+r.Intn(140))
		}
		for x := 8; x+8 < w; x += 8 {
			if r.Intn(6) == 0 {
				continue // a space
			}
			for n := 2 + r.Intn(2); n > 0; n-- { // a letter: two or three strokes with a soft edge
				if at := r.Intn(5); r.Intn(2) == 0 {
					for j := 0; j < 11; j++ {
						f.Y[(y+j)*f.StrideY+x+at], f.Y[(y+j)*f.StrideY+x+at+1] = 40, 150
					}
				} else {
					for i := 0; i < 6; i++ {
						f.Y[(y+2*at)*f.StrideY+x+i], f.Y[(y+2*at+1)*f.StrideY+x+i] = 40, 150
					}
				}
			}
			for j := 0; j < 6; j++ {
				for i := 0; i < 4; i++ {
					f.U[(y/2+j)*f.StrideC+x/2+i], f.V[(y/2+j)*f.StrideC+x/2+i] = u, v
				}
			}
		}
	}
	return f
}

type box struct{ x0, y0, x1, y1 int } // even numbers

// shown puts the page, from line off on, into the box of the picture.
func shown(dst, page *media.Frame, b box, off int) {
	for y := b.y0; y < b.y1; y++ {
		copy(dst.Y[y*dst.StrideY+b.x0:y*dst.StrideY+b.x1], page.Y[(y-b.y0+off)*page.StrideY+b.x0:])
	}
	for y := b.y0 / 2; y < b.y1/2; y++ {
		o := (y-b.y0/2)*2 + off // an odd offset: the mean of two lines, as a conversion would have it
		for x := b.x0 / 2; x < b.x1/2; x++ {
			a, c := (o/2)*page.StrideC+x, ((o+1)/2)*page.StrideC+x
			dst.U[y*dst.StrideC+x] = byte((int(page.U[a]) + int(page.U[c]) + 1) / 2)
			dst.V[y*dst.StrideC+x] = byte((int(page.V[a]) + int(page.V[c]) + 1) / 2)
		}
	}
}

type run struct {
	e              *Encoder
	at             time.Time
	frames, recons [][]byte
}

func newRun(t testing.TB, w, h, bps, workers int) *run {
	e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: bps, KeyMaxBytes: 60_000, RefreshPeriod: 60})
	e.SetWorkers(workers)
	e.SetMotion(nil)
	return &run{e: e, at: time.Unix(1000, 0)}
}

func (r *run) put(t testing.TB, f *media.Frame, after time.Duration) *media.EncodedFrame {
	t.Helper()
	r.at = r.at.Add(after)
	f.Captured = r.at
	ef, err := r.e.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	if ef != nil {
		r.frames, r.recons = append(r.frames, ef.Data), append(r.recons, packed(r.e.Recon()))
	}
	return ef
}

// settle: the picture stands until the encoder rests.
func (r *run) settle(t testing.TB, f *media.Frame) {
	t.Helper()
	for i := 0; r.put(t, f, 33*time.Millisecond) != nil || !r.e.sharp(); i++ {
		if i > 600 {
			t.Fatal("a still picture never comes to rest")
		}
	}
}

const tick = 66 * time.Millisecond

// The proof: whatever moves, both of ffmpeg's decoders give the encoder's own pictures, byte for byte.
func TestTheScrollIsBitExactWithFFmpeg(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg: the vectors are NOT verified in this run")
	}
	for _, c := range []struct {
		w, h    int
		pane    box
		workers int
	}{
		{640, 360, box{0, 0, 640, 360}, 1},
		{640, 360, box{0, 48, 640, 344}, 4},
		{640, 360, box{200, 50, 460, 310}, 2},
		{1918, 1078, box{0, 90, 1918, 1030}, 4},
		{1920, 1080, box{300, 0, 1400, 1080}, 3},
		{320, 180, box{0, 0, 320, 180}, 1},
	} {
		t.Run(fmt.Sprintf("%dx%d %v", c.w, c.h, c.pane), func(t *testing.T) {
			page := textPage(c.w, 6000, 3)
			back := textPage(c.w, c.h, 4)
			r := newRun(t, c.w, c.h, 6_000_000, c.workers)
			off, found, odd := 1500, 0, 0
			pic := func() *media.Frame {
				f := cloneFrame(back)
				shown(f, page, c.pane, off)
				return f
			}
			for i := 0; i < 4; i++ {
				r.put(t, pic(), tick)
			}
			rnd := rand.New(rand.NewSource(1))
			for i, d := range []int{40, 92, 1, 3, 2, -2, -40, 93, -93, 7, 15, 16, 17, 100, -100, 255, -255, 0, 254, 5, 5, -5, 33, 300, 60, 60, -1, 11} {
				if d >= c.pane.y1-c.pane.y0-32 || -d >= c.pane.y1-c.pane.y0-32 {
					d /= 4
				}
				off += d
				f := pic()
				switch i % 7 {
				case 3: // something else changes too: a caret, a pointer
					x, y := rnd.Intn(c.w-20), rnd.Intn(c.h-20)
					for j := 0; j < 14; j++ {
						for k := 0; k < 9; k++ {
							f.Y[(y+j)*f.StrideY+x+k] = 16
						}
					}
				case 5:
					r.e.SetBitrate(1_000_000 + rnd.Intn(8_000_000))
				}
				if i == 20 {
					r.e.RequestKeyFrame()
				}
				ef := r.put(t, f, tick)
				if ef != nil && !ef.Key && d != 0 && r.e.LastMotion().DY == d {
					found++
					if d&1 != 0 {
						odd++
					}
				}
			}
			r.settle(t, pic())
			if found < 18 || odd < 6 {
				t.Errorf("the vector was right %d times, %d of them odd", found, odd)
			}
			checkAgainstFFmpeg(t, c.w, c.h, r.frames, r.recons)
		})
	}
}

// A long random walk: dropped pictures, changes that go back, noise, a new page.
func TestScrollAnythingGoesBitExact(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg")
	}
	for seed := int64(1); seed <= 6; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		w, h := 16*(10+rnd.Intn(30))+2*rnd.Intn(8), 16*(8+rnd.Intn(20))+2*rnd.Intn(8)
		page, back := textPage(w, 4000, seed), textPage(w, h, seed+100)
		pane := box{2 * rnd.Intn(w/8), 2 * rnd.Intn(h/8), w - 2*rnd.Intn(w/8), h - 2*rnd.Intn(h/8)}
		r := newRun(t, w, h, 300_000+rnd.Intn(3_000_000), 1+rnd.Intn(4))
		off, dropped := 1500, 0
		var last *media.Frame
		for i := 0; i < 90; i++ {
			f := cloneFrame(back)
			switch k := rnd.Intn(12); {
			case k < 6:
				off = min(max(off+rnd.Intn(161)-80, 0), 4000-h)
			case k == 6:
				off = rnd.Intn(4000 - h)
			case k == 7 && last != nil:
				f = cloneFrame(last)
			case k == 8:
				back = textPage(w, h, int64(i))
			}
			shown(f, page, pane, off)
			if rnd.Intn(5) == 0 {
				for n := 0; n < 500; n++ {
					f.Y[rnd.Intn(len(f.Y))] = byte(rnd.Intn(256))
					f.U[rnd.Intn(len(f.U))] = byte(rnd.Intn(256))
				}
			}
			if rnd.Intn(25) == 0 {
				r.e.RequestKeyFrame()
			}
			if r.put(t, f, time.Duration(rnd.Intn(120))*time.Millisecond) == nil {
				dropped++
			}
			last = f
		}
		if dropped == 0 {
			t.Logf("seed %d: no picture was dropped", seed)
		}
		checkAgainstFFmpeg(t, w, h, r.frames, r.recons)
	}
}

// The point of it: a scrolling page is sharp at a rate at which it is mush without the vector.
func TestAScrollStaysSharp(t *testing.T) {
	w, h := 1280, 720
	page := textPage(w, 6000, 5)
	for _, step := range []int{40, 92, 93} {
		var db, mid [2]float64
		for k, on := range []bool{false, true} {
			e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 15, BitrateBps: 3_600_000, KeyMaxBytes: 60_000})
			if on {
				e.SetMotion(nil)
			}
			at := time.Unix(1000, 0)
			f := media.NewFrame(w, h)
			shown(f, page, box{0, 0, w, h}, 0)
			for i := 0; i < 60; i++ {
				at = at.Add(tick)
				f.Captured = at
				if _, err := e.Encode(f); err != nil {
					t.Fatal(err)
				}
			}
			var all []float64
			for i := 1; i <= 15; i++ {
				g := media.NewFrame(w, h)
				shown(g, page, box{0, 0, w, h}, i*step)
				at = at.Add(tick)
				g.Captured = at
				ef, err := e.Encode(g)
				if err != nil {
					t.Fatal(err)
				}
				if on && ef == nil {
					t.Errorf("step %d: picture %d was dropped", step, i)
				}
				all = append(all, psnrY(g, e.Recon()))
			}
			slices.Sort(all)
			db[k], mid[k] = all[0], all[len(all)/2]
		}
		t.Logf("step %d: middle picture %.1f dB without, %.1f with the vector, worst %.1f and %.1f", step, mid[0], mid[1], db[0], db[1])
		if mid[1] < 32 || db[1] < db[0]+12 {
			t.Errorf("step %d: not sharp", step)
		}
	}
}

func TestAStillPictureRests(t *testing.T) {
	w, h := 640, 360
	r := newRun(t, w, h, 2_000_000, 1)
	f := textPage(w, h, 7)
	r.settle(t, f)
	if p := psnrY(f, r.e.Recon()); p < 38 {
		t.Errorf("it rests at %.1f dB", p)
	}
	f.Same = true
	n, size := 0, 0
	for i := 0; i < 90; i++ { // three seconds
		if ef := r.put(t, f, time.Second/30); ef != nil {
			n++
			size = max(size, len(ef.Data))
		}
	}
	if n < 44 || n > 46 {
		t.Errorf("%d signs of life in three seconds, want 15 a second", n)
	}
	if size > 300 {
		t.Errorf("a sign of life of %d bytes", size)
	}
	// what changes goes out at once, and a key frame that is asked for too
	g := cloneFrame(f)
	g.Same = false
	g.Y[100*g.StrideY+100] ^= 0x80
	if r.put(t, g, time.Millisecond) == nil {
		t.Error("a change was held back")
	}
	r.settle(t, g)
	r.e.RequestKeyFrame()
	if ef := r.put(t, g, time.Millisecond); ef == nil || !ef.Key {
		t.Error("the key frame was held back")
	}
	if haveFFmpeg() {
		checkAgainstFFmpeg(t, w, h, r.frames, r.recons)
	}
}

// "Same" is a promise about the picture the encoder had last. Of any other picture it is not believed.
func TestSameIsBelievedOnlyOfTheLastPicture(t *testing.T) {
	r := newRun(t, 320, 180, 2_000_000, 1)
	r.settle(t, textPage(320, 180, 1))
	g := textPage(320, 180, 2)
	g.Same = true
	r.settle(t, g)
	if p := psnrY(g, r.e.Recon()); p < 35 {
		t.Fatalf("the decoder still shows the old picture (%.1f dB)", p)
	}
}

func TestScrollDoesNotDependOnTheWorkers(t *testing.T) {
	page := textPage(640, 3000, 2)
	var ref [][]byte
	for _, workers := range []int{1, 2, 5, 8} {
		r := newRun(t, 640, 360, 3_000_000, workers)
		for i := 0; i < 25; i++ {
			f := media.NewFrame(640, 360)
			shown(f, page, box{100, 20, 640, 350}, max(0, i-6)*37)
			r.put(t, f, tick)
		}
		if ref == nil {
			ref = r.frames
		}
		if len(ref) != len(r.frames) {
			t.Fatalf("%d workers: %d pictures, not %d", workers, len(r.frames), len(ref))
		}
		for i := range ref {
			if !bytes.Equal(ref[i], r.frames[i]) {
				t.Fatalf("picture %d differs with %d workers", i, workers)
			}
		}
	}
}

func TestTheLogSaysWhatTheScrollDid(t *testing.T) {
	var lines []string
	e := mustNew(t, media.EncoderConfig{W: 640, H: 360, FPS: 30, BitrateBps: 3_000_000})
	e.SetMotion(func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
	page, at := textPage(640, 4000, 2), time.Unix(1000, 0)
	for i := 0; i < 90; i++ { // two seconds of scrolling, four of nothing
		f := media.NewFrame(640, 360)
		shown(f, page, box{0, 0, 640, 360}, min(i, 30)*40)
		at = at.Add(tick)
		f.Captured = at
		if _, err := e.Encode(f); err != nil {
			t.Fatal(err)
		}
	}
	t.Log(strings.Join(lines, "\n"))
	if len(lines) < 2 || len(lines) > 4 || !strings.Contains(lines[1], "(40 to 40 lines)") {
		t.Fatalf("%d lines", len(lines))
	}
}

// 15 signs of life a second at every pace the loop may have, also when its turns come some milliseconds early or late.
func TestSignsOfLifeAtEveryPace(t *testing.T) {
	for _, c := range []struct{ fps, least, most int }{{15, 145, 151}, {20, 95, 201}, {25, 120, 170}, {30, 145, 155}, {60, 145, 155}} {
		e := mustNew(t, media.EncoderConfig{W: 320, H: 180, FPS: c.fps, BitrateBps: 2_000_000})
		e.SetMotion(nil)
		r := &run{e: e, at: time.Unix(1000, 0)}
		f := textPage(320, 180, 7)
		r.settle(t, f)
		f.Same = true
		rnd := rand.New(rand.NewSource(1))
		began, n, longest, last := r.at, 0, time.Duration(0), r.at
		for i := 1; i <= 10*c.fps; i++ {
			at := began.Add(time.Duration(i)*time.Second/time.Duration(c.fps) + time.Duration(rnd.Intn(9)-4)*time.Millisecond)
			if r.put(t, f, at.Sub(r.at)) != nil {
				n, longest, last = n+1, max(longest, at.Sub(last)), at
			}
		}
		if n < c.least || n > c.most || longest > 110*time.Millisecond {
			t.Errorf("%d pictures a second: %d signs of life in ten seconds, the longest silence %s", c.fps, n, longest)
		}
	}
}
