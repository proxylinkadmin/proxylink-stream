// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"bytes"
	"math/rand"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

func sharpRun(t testing.TB, w, h, bps, workers int) *run {
	r := newRun(t, w, h, bps, workers)
	r.e.SetSharp()
	return r
}

func TestSadModesIsTheGoOne(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 200; n++ {
		var src [16]byte
		var preds [nBModes][16]byte
		r.Read(src[:])
		for i := range preds {
			r.Read(preds[i][:])
		}
		var a, b [nBModes]int32
		sadModes(&src, &preds, &a)
		sadModesGo(&src, &preds, &b)
		if a != b {
			t.Fatal(a, b)
		}
	}
}

// The proof of the new tools: key frames whole and in parts, sharpening, scrolls, noise and drops, at several
// sizes, rates and numbers of workers. Both of ffmpeg's decoders must give the encoder's own pictures.
func TestSharpIsBitExactWithFFmpeg(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg: NOT verified in this run")
	}
	for _, c := range []struct{ w, h, bps, workers int }{
		{640, 360, 6_000_000, 1}, {640, 360, 300_000, 3}, {1918, 1078, 4_000_000, 2}, {1918, 1078, 700_000, 4}, {34, 18, 300_000, 1}, {320, 180, 500_000, 2},
	} {
		r := sharpRun(t, c.w, c.h, c.bps, c.workers)
		page, photo := textPage(c.w, c.h+3000, 3), photoPage(c.w, c.h, 9)
		rnd := rand.New(rand.NewSource(int64(c.w + c.bps)))
		whole, parts, off := 0, 0, 100
		f := media.NewFrame(c.w, c.h)
		shown(f, page, box{0, 0, c.w, c.h}, off)
		for n := 0; n < 90; n++ {
			switch {
			case n%30 == 7:
				r.e.RequestKeyFrame()
				r.e.SetFocus(rnd.Intn(c.w), rnd.Intn(c.h))
			case n%30 > 20 && n < 60: // a scroll
				off += rnd.Intn(60)
				f = cloneFrame(f)
				shown(f, page, box{0, 0, c.w, c.h}, off)
			case n == 65:
				f = photo
			case n > 70 && n < 80: // noise in a corner
				f = cloneFrame(f)
				for y := 0; y < c.h/3; y++ {
					rnd.Read(f.Y[y*f.StrideY:][:c.w/3])
				}
			}
			if ef := r.put(t, f, 33*time.Millisecond); ef != nil && ef.Key {
				if r.e.LastKeyPlan().Whole {
					whole++
				} else {
					parts++
				}
			}
		}
		t.Logf("%+v: %d pictures, key frames %d whole %d in parts", c, len(r.frames), whole, parts)
		checkAgainstFFmpeg(t, c.w, c.h, r.frames, r.recons)
	}
}

func TestSharpDoesNotDependOnTheWorkers(t *testing.T) {
	var want [][]byte
	for _, workers := range []int{1, 2, 5} {
		r := sharpRun(t, 1280, 720, 1_500_000, workers)
		page := textPage(1280, 2000, 3)
		f := media.NewFrame(1280, 720)
		for n := 0; n < 30; n++ {
			f = cloneFrame(f)
			shown(f, page, box{0, 0, 1280, 720}, max(0, n-15)*17)
			if n == 12 {
				r.e.RequestKeyFrame()
			}
			r.put(t, f, 33*time.Millisecond)
		}
		if want == nil {
			want = r.frames
		} else if len(want) != len(r.frames) {
			t.Fatalf("%d workers: %d pictures, not %d", workers, len(r.frames), len(want))
		}
		for i := range want {
			if !bytes.Equal(want[i], r.frames[i]) {
				t.Fatalf("%d workers: picture %d differs", workers, i)
			}
		}
	}
}

// A picture lost for good is repaired from golden: the decoder that never got the lost ones shows the encoder's
// own picture again. ffmpeg decodes the stream with the lost pictures taken out.
func TestRepairFromGoldenIsBitExact(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg: NOT verified in this run")
	}
	const w, h = 1280, 720
	r := sharpRun(t, w, h, 3_600_000, 2)
	page := textPage(w, h+2000, 3)
	f := media.NewFrame(w, h)
	shown(f, page, box{0, 0, w, h}, 0)
	var got, recon [][]byte
	good := uint64(0)
	lost := false
	put := func(gone bool) *media.EncodedFrame {
		ef := r.put(t, f, 33*time.Millisecond)
		if ef == nil {
			return nil
		}
		if gone {
			lost = true
		}
		if !lost {
			got, recon, good = append(got, ef.Data), append(recon, packed(r.e.Recon())), r.e.Number()
		}
		return ef
	}
	for n := 0; n < 60; n++ {
		put(false)
	}
	for round := 0; round < 4; round++ {
		// a window opens; two pictures of it are lost and what follows cannot be used
		f = cloneFrame(f)
		shown(f, page, box{200, 100 + 40*round, 700, 400 + 40*round}, 500+90*round)
		put(true)
		put(true)
		if round == 2 { // meanwhile something else changes too
			f = cloneFrame(f)
			shown(f, page, box{800, 300, 1200, 500}, 900)
		}
		put(false)
		r.e.RequestRepair(good)
		lost = false
		ef := put(false)
		if ef == nil || ef.Key {
			t.Fatalf("round %d: no repair, %v", round, ef != nil)
		}
		t.Logf("round %d: the repair has %d bytes, %.1f dB", round, len(ef.Data), psnrY(f, r.e.Recon()))
		if len(ef.Data) > 50_000 {
			t.Errorf("round %d: a repair of %d bytes", round, len(ef.Data))
		}
		for n := 0; n < 40; n++ {
			put(false)
		}
	}
	checkAgainstFFmpeg(t, w, h, got, recon)

	// a viewer that has less than the mark, or nothing, gets a key frame
	r.e.RequestRepair(min(r.e.gold.ref[0].mark, r.e.gold.ref[1].mark) - 1)
	if ef := put(false); ef == nil || !ef.Key {
		t.Fatal("a viewer without the golden picture was sent a repair")
	}
	r.e.RequestRepair(0)
	if ef := put(false); ef == nil || !ef.Key {
		t.Fatal("a viewer without any picture was sent a repair")
	}
}

// The key frame of a screen that stands still is made once.
func TestTheSameKeyFrameIsKept(t *testing.T) {
	r := sharpRun(t, 1280, 720, 8_000_000, 2)
	f := textPage(1280, 720, 4)
	r.settle(t, f)
	first := r.frames[0]
	for n := 0; n < 3; n++ {
		r.e.RequestKeyFrame()
		ef := r.put(t, f, 33*time.Millisecond)
		if ef == nil || !ef.Key || !r.e.LastKeyPlan().Kept {
			t.Fatalf("%d: %+v", n, r.e.LastKeyPlan())
		}
		if !bytes.Equal(first, ef.Data) {
			t.Fatal("not the same one")
		}
		r.settle(t, f)
	}
	f = cloneFrame(f)
	f.Y[5000] ^= 90
	r.put(t, f, 33*time.Millisecond)
	r.e.RequestKeyFrame()
	if r.put(t, f, 33*time.Millisecond); r.e.LastKeyPlan().Kept {
		t.Fatal("a key frame of another picture was sent again")
	}
	if haveFFmpeg() {
		checkAgainstFFmpeg(t, 1280, 720, r.frames, r.recons)
	}
}

// The first picture is a key frame anyway: it answers whatever was asked before it. (A new size and another
// screen always ask: streamer/resize.go.)
func TestARequestBeforeTheFirstPictureGivesOneKeyFrame(t *testing.T) {
	for _, sharp := range []bool{false, true} {
		r := newRun(t, 1280, 720, 3_600_000, 2)
		if sharp {
			r.e.SetSharp()
		}
		f, keys := textPage(1280, 720, 4), 0
		r.e.RequestKeyFrame()
		for n := 0; n < 10; n++ {
			if ef := r.put(t, f, 200*time.Millisecond); ef != nil && ef.Key {
				keys++
			}
		}
		if keys != 1 {
			t.Errorf("sharp %v: %d key frames, want 1", sharp, keys)
		}
		r.e.RequestKeyFrame()
		if ef := r.put(t, f, 200*time.Millisecond); ef == nil || !ef.Key {
			t.Errorf("sharp %v: a later request gave no key frame", sharp)
		}
	}
}

// The pointer may still be told in the coordinates of a larger picture.
func TestAPointerOutsideThePicture(t *testing.T) {
	for _, p := range [][2]int{{1279, 719}, {1280, 0}, {0, 720}, {1919, 1079}, {65535, 65535}, {-1, -1}} {
		r := sharpRun(t, 1280, 720, 600_000, 2) // so slow that the key frame comes in parts
		r.e.SetFocus(p[0], p[1])
		f := textPage(1280, 720, 4)
		for n := 0; n < 5; n++ {
			r.put(t, f, 33*time.Millisecond)
		}
		if r.e.LastKeyPlan().Whole {
			t.Fatal("a whole key frame: the order was not used, this shows nothing")
		}
	}
}

// What moves is coded as without SetSharp: no 4x4 modes and the format's own probabilities, for both cost the
// processor time that more pictures need. What rests has them, also beside a film, and a page is sharp soon after
// its scroll ends.
func TestWhatMovesHasNoCostlyTools(t *testing.T) {
	const w, h = 1280, 720
	page := textPage(w, 9000, 3)
	for _, film := range []bool{false, true} {
		rnd := rand.New(rand.NewSource(5))
		r := sharpRun(t, w, h, 3_600_000, 2)
		off, moving, plain, beside := 0, 0, 0, 0
		pic := func(n int) *media.Frame {
			f := media.NewFrame(w, h)
			shown(f, page, box{0, 0, w, h}, off)
			if film {
				playInto(f, box{35, 41, 700, 460}, n, rnd)
			}
			return f
		}
		for n := 0; n < 60; n++ {
			if !film {
				switch {
				case n%9 == 8: // the PC was late: more than a vector can say
					off += 300
				case n%4 != 3: // or the picture is the one before
					off += 61 + n%3
				}
			}
			if ef := r.put(t, pic(n), tick); ef == nil || ef.Key {
				continue
			}
			moving++
			blocks := 0
			for i := range r.e.mbs {
				if mb := &r.e.mbs[i]; mb.bpred {
					blocks++
					if mb.sel != selRefine {
						t.Fatalf("film %v, picture %d: macroblock %d of kind %d has 4x4 modes", film, n, i, mb.sel)
					}
				}
			}
			if blocks == 0 && r.e.sh.anew == 0 {
				plain++
			} else {
				beside++
			}
		}
		t.Logf("film %v: %d pictures, %d without the costly tools, %d with them for what rests", film, moving, plain, beside)
		// none has them today; 13 of 59 when a page rests as soon as one picture repeats the last (passed)
		if beside > 2 || moving < 50 {
			t.Errorf("film %v: only %d of %d pictures are cheap", film, plain, moving)
		}
		if film {
			continue
		}
		f := pic(0)
		for n := 1; ; n++ {
			r.put(t, f, 33*time.Millisecond)
			if db := psnrY(f, r.e.Recon()); db >= 35 {
				t.Logf("35 dB %d ms after the scroll ended", n*33)
				break
			}
			if n > 45 {
				t.Fatal("1.5 s after the scroll the page is not sharp")
			}
		}
	}
}

// A film on a thin line is as coarse as the quantiser goes. What stands still in it for a moment is not a page to be
// made anew: a handful of such macroblocks in each picture cost a third more processor time.
func TestAFilmOnAThinLineHasNoCostlyTools(t *testing.T) {
	const w, h = 1280, 720
	rnd := rand.New(rand.NewSource(5))
	page := textPage(w, h, 3)
	r := sharpRun(t, w, h, 700_000, 2)
	r.settle(t, page)
	coarse := 0
	for n := 0; n < 90; n++ {
		f := cloneFrame(r.e.lastIn)
		if n%25 < 10 {
			playInto(f, box{35, 41, 700, 460}, n, rnd)
		} else {
			playInto(f, box{35, 41, 300, 200}, n, rnd) // only a part of it goes on
		}
		if ef := r.put(t, f, tick); ef == nil {
			continue
		}
		if r.e.LastQ() > 60 {
			coarse++
		}
		if r.e.segQ != nil && r.e.sh.anew != 0 {
			t.Fatalf("picture %d: %d macroblocks are made anew beside a film, without a mosaic", n, r.e.sh.anew)
		}
	}
	if t.Logf("%d of 90 pictures are coarse", coarse); coarse < 15 {
		t.Error("this proves nothing")
	}
}

// The size of a key frame is reckoned from a few rows, and what the last picture made of them (a film, nothing) must
// not count: a key frame is coded anew everywhere. Reckoned too large, it comes coarser than the line allows.
func TestTheKeyFramesEstimateAfterAFilm(t *testing.T) {
	const w, h = 1280, 720
	rnd := rand.New(rand.NewSource(5))
	r := sharpRun(t, w, h, 3_600_000, 2)
	r.settle(t, textPage(w, h, 3))
	for n := 0; n < 30; n++ {
		f := cloneFrame(r.e.lastIn)
		playInto(f, box{0, 0, 900, h}, n, rnd)
		r.put(t, f, tick)
	}
	film := 0
	for i := range r.e.mbs {
		if r.e.mbs[i].sel == selFilm {
			film++
		}
	}
	if film < len(r.e.mbs)/3 {
		t.Fatalf("only %d of %d macroblocks are a film: this proves nothing", film, len(r.e.mbs))
	}
	for _, q := range []int{20, 50, 90} {
		size, db := r.e.sampleKey(q)
		for i := range r.e.mbs {
			r.e.mbs[i].sel = selChanged
		}
		wantSize, wantDB := r.e.sampleKey(q)
		t.Logf("quantiser index %d: %.0f bytes at %.1f dB, want %.0f at %.1f", q, size, db, wantSize, wantDB)
		if d := size / wantSize; d < 0.96 || d > 1.04 || db < wantDB-0.4 || db > wantDB+0.4 {
			t.Errorf("quantiser index %d: %.0f bytes at %.1f dB, want %.0f at %.1f", q, size, db, wantSize, wantDB)
		}
		for i := range r.e.mbs {
			r.e.mbs[i].sel = selFilm
		}
	}
}
