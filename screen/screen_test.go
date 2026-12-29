// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package screen

import (
	"errors"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

type pics struct {
	q      []*media.BGRA
	closed bool
	err    error
}

func (p *pics) Name() string { return "test" }
func (p *pics) Next(time.Duration) (*media.BGRA, error) {
	if len(p.q) == 0 {
		return nil, p.err
	}
	b := p.q[0]
	p.q = p.q[1:]
	return b, nil
}
func (p *pics) Close() error         { p.closed = true; return nil }
func (p *pics) Stats() capture.Stats { return capture.Stats{} }

func pic(w, h int) *media.BGRA {
	return &media.BGRA{W: w, H: h, Stride: 4 * w, Pix: make([]byte, 4*w*h), Captured: time.Now()}
}

// A picture of another size is the session's next frame at that size, never an error.
func TestAPictureOfAnotherSizeIsAFrameOfThatSize(t *testing.T) {
	c := &pics{q: []*media.BGRA{pic(1281, 721), pic(1920, 1080)}}
	s := &Source{cap: c, workers: 1, w: 1024, h: 768, f: media.NewFrame(1024, 768)}
	f, err := s.Next(time.Millisecond)
	if err != nil || f == nil || f.W != 1280 || f.H != 720 {
		t.Fatalf("first: %v %+v", err, f)
	}
	if w, h := s.Size(); w != 1280 || h != 720 {
		t.Fatalf("Size %dx%d", w, h)
	}
	f, err = s.Next(time.Millisecond)
	if err != nil || f.W != 1920 || f.H != 1080 || len(f.Y) != 1920*1080 {
		t.Fatalf("second: %v %dx%d", err, f.W, f.H)
	}
	if f, err = s.Next(time.Millisecond); f != nil || err != nil {
		t.Fatal("nothing new is nil, nil")
	}
}

func TestAPictureThatIsNoScreenIsAnError(t *testing.T) {
	for _, p := range []*media.BGRA{pic(1, 600), pic(MaxSide+2, 2)} {
		s := &Source{cap: &pics{q: []*media.BGRA{p}}, workers: 1, w: 800, h: 600, f: media.NewFrame(800, 600)}
		if _, err := s.Next(time.Millisecond); err == nil {
			t.Fatalf("%dx%d taken", p.W, p.H)
		}
	}
}

// What a session holds (the display that is kept on) is held before the capture opens, for as long as the
// source is open, and let go when it is closed and when it cannot be opened: the streamer of a managed PC
// lives on after a session, so nobody else would let it go.
func TestWhatIsHeldIsLetGo(t *testing.T) {
	held, c := 0, &pics{q: []*media.BGRA{pic(64, 64)}}
	hold := func() func() {
		held++
		return func() {
			if !c.closed {
				t.Error("let go before the capture was closed")
			}
			held--
		}
	}
	opens := func(string) (capture.Capturer, error) {
		if held != 1 {
			t.Error("the capture opens and nothing is held")
		}
		return c, nil
	}
	s, err := open(opens, "auto", 1, 0, hold)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Next(0); err != nil || held != 1 {
		t.Fatalf("held %d while the source is open, %v", held, err)
	}
	if s.Close(); held != 0 {
		t.Fatal("still held after Close")
	}
	c = &pics{err: errors.New("broken")}
	if _, err := open(opens, "auto", 1, 0, hold); err == nil || held != 0 {
		t.Fatalf("held %d after a capture that gave no picture, %v", held, err)
	}
	c.closed = true // there is none to close
	no := func(string) (capture.Capturer, error) { return nil, errors.New("no capture") }
	if _, err := open(no, "auto", 1, 0, hold); err == nil || held != 0 {
		t.Fatalf("held %d after a capture that did not open, %v", held, err)
	}
}

// A picture is converted in parts only when it is told against the very picture the frame is of. One that was
// taken from Windows and never came here, another path's or another size's makes it whole.
func TestPartsOnlyAgainstThePictureInHand(t *testing.T) {
	mk := func(seq, base uint64, v byte, parts ...media.Rect) *media.BGRA {
		p := pic(64, 48)
		for i := range p.Pix {
			p.Pix[i] = v
		}
		p.Seq, p.Base, p.Changed = seq, base, parts
		return p
	}
	corner := media.Rect{X0: 0, Y0: 0, X1: 8, Y1: 8}
	c := &pics{q: []*media.BGRA{mk(1, 0, 0), mk(2, 1, 255, corner), mk(4, 3, 255, corner), mk(5, 4, 0, corner), mk(6, 0, 0)}}
	s := &Source{cap: c, workers: 1, w: 64, h: 48, f: media.NewFrame(64, 48)}
	for i, want := range [][2]byte{{16, 16}, {235, 16}, {235, 235}, {16, 235}, {16, 16}} { // the corner, the rest
		f, err := s.Next(0)
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]byte{f.Y[0], f.Y[47*64+63]}; got != want {
			t.Fatalf("picture %d: %v, want %v", i, got, want)
		}
	}
	if n := s.Converted(); n.Parts != 2 || n.Wholes != 3 || n.PartPct < 2 || n.PartPct > 2.2 {
		t.Fatalf("%+v", n)
	}
}

// A rectangle that Windows left out never stays: whenever the whole screen is at hand the rest of the picture is
// compared with it, the wrong place is put right and counted, and the repaired picture goes out, also when
// nothing else changed. Where all was right, a second look at a picture at rest is no new picture.
func TestAChangeThatWasNotNamedIsRepaired(t *testing.T) {
	const w, h = 320, 200
	screen := pic(w, h)
	paint := func(r media.Rect, v byte) {
		for y := r.Y0; y < r.Y1; y++ {
			for x := r.X0 * 4; x < r.X1*4; x++ {
				screen.Pix[y*screen.Stride+x] = v
			}
		}
	}
	name := uint64(0)
	take := func(base uint64, entire bool, named ...media.Rect) *media.BGRA {
		name++
		p := *screen
		p.Pix = append([]byte(nil), screen.Pix...)
		p.Seq, p.Base, p.Changed, p.Entire = name, base, named, entire
		return &p
	}
	for _, workers := range []int{1, 3} {
		name = 0
		paint(media.Rect{X1: w, Y1: h}, 20)
		c := &pics{}
		s := &Source{cap: c, workers: workers, w: w, h: h, f: media.NewFrame(w, h)}
		next := func(p *media.BGRA) *media.Frame {
			c.q = append(c.q, p)
			f, err := s.Next(0)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
		right := func() bool {
			f := media.NewFrame(w, h)
			media.BGRAToI420(f, screen)
			return media.SamePicture(f, s.f)
		}
		next(take(0, true))
		a, b := media.Rect{X0: 10, Y0: 10, X1: 50, Y1: 40}, media.Rect{X0: 201, Y0: 151, X1: 209, Y1: 160}
		paint(a, 200)
		if next(take(name, true, a)) == nil || !right() || s.Converted().Mismatches != 0 || s.Converted().Checks != 1 {
			t.Fatalf("all was named: %+v", s.Converted())
		}
		// b is left out, and the picture in hand is only a copy: it cannot be seen yet
		paint(a, 90)
		paint(b, 255)
		if next(take(name, false, a)) == nil || right() {
			t.Fatal("this test shows nothing")
		}
		// the screen rests and is fetched whole: the place is repaired and the picture goes out
		if next(take(name, true)) == nil || !right() {
			t.Fatal("a change that was not named stays")
		}
		if n := s.Converted(); n.Mismatches != 1 || n.WrongRows != 5 { // rows 150 to 159
			t.Fatalf("%+v", n)
		}
		if next(take(name, true)) != nil || s.Converted().Mismatches != 1 {
			t.Fatal("the same picture went out again")
		}
		// left out while something else changes, with the whole screen at hand: repaired in the same picture
		paint(a, 7)
		paint(b, 8)
		if next(take(name, true, a)) == nil || !right() || s.Converted().Mismatches != 2 {
			t.Fatalf("%+v", s.Converted())
		}
	}
}

// A screen over the limit is handed out smaller and says its own size; one that fits is handed out as it is.
func TestALargeScreenIsShownSmaller(t *testing.T) {
	c := &pics{q: []*media.BGRA{pic(2736, 1824), pic(2736, 1824), pic(1920, 1080), pic(3840, 2160)}}
	s, err := open(func(string) (capture.Capturer, error) { return c, nil }, "auto", 2, 2_100_000, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w, h := s.Full(); w != 2736 || h != 1824 {
		t.Fatalf("Full %dx%d before the first picture is taken", w, h)
	}
	for i, want := range [][4]int{{1368, 912, 2736, 1824}, {1368, 912, 2736, 1824}, {1920, 1080, 1920, 1080}, {1920, 1080, 3840, 2160}} {
		f, err := s.Next(time.Millisecond)
		if err != nil || f == nil {
			t.Fatal(i, err)
		}
		w, h := s.Size()
		if fw, fh := f.Full(); f.W != want[0] || f.H != want[1] || w != f.W || h != f.H || fw != want[2] || fh != want[3] || len(f.Y) != f.W*f.H {
			t.Fatalf("picture %d: %dx%d of %dx%d, Size %dx%d, want %v", i, f.W, f.H, fw, fh, w, h, want)
		}
	}
	// back to a screen that fits at the picture size of the large one: the old "smaller" does not stay
	c.q = []*media.BGRA{pic(1920, 1080)}
	if f, _ := s.Next(time.Millisecond); f == nil || f.FullW != 0 {
		t.Fatalf("%+v", f)
	}
}

// A smaller picture and a second look at a screen at rest: the same screen is no new picture, a change that Windows
// did not name is. And a screen of the smaller picture's own size after it is converted whole.
func TestASmallerPictureAtRestIsNoNews(t *testing.T) {
	const w, h = 640, 400
	mk := func(w, h int, seq, base uint64, v byte, entire bool) *media.BGRA {
		p := pic(w, h)
		for i := range p.Pix {
			p.Pix[i] = v
		}
		p.Seq, p.Base, p.Entire = seq, base, entire
		return p
	}
	c := &pics{q: []*media.BGRA{mk(w, h, 1, 0, 20, true), mk(w, h, 2, 1, 20, true), mk(w, h, 3, 2, 20, false),
		mk(w, h, 4, 3, 200, true), mk(w/2, h/2, 5, 4, 90, true)}}
	s, err := open(func(string) (capture.Capturer, error) { return c, nil }, "auto", 2, w*h/4, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []byte{33, 0, 0, 188, 93} { // of the picture's luma, 0 = no news
		f, err := s.Next(0)
		if err != nil {
			t.Fatal(err)
		}
		if f == nil {
			if want != 0 {
				t.Fatalf("picture %d did not go out", i)
			}
			continue
		}
		if f.W != w/2 || f.H != h/2 || f.Y[0] != want {
			t.Fatalf("picture %d: %dx%d, luma %d, want %d", i, f.W, f.H, f.Y[0], want)
		}
	}
	if fw, fh := s.Full(); fw != w/2 || fh != h/2 {
		t.Fatalf("Full %dx%d", fw, fh)
	}
	if n := s.Converted(); n.Wholes != 3 || n.Checks != 2 || n.Mismatches != 1 {
		t.Fatalf("%+v", n)
	}
}
