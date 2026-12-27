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
