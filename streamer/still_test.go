// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

func TestThePaceOfAStillPicture(t *testing.T) {
	at := time.Now()
	run := func(every time.Duration, turns int) (encoded []time.Duration) {
		s := still{every: every}
		s.owe()
		for i := 0; i < turns; i++ {
			d := time.Duration(i) * 10 * time.Millisecond
			if !s.skip(at.Add(d)) {
				s.sent(at.Add(d))
				encoded = append(encoded, d)
			}
		}
		return
	}
	got := run(200*time.Millisecond, 200) // two seconds
	want := []int{0, 100, 200, 300, 400, 500, 600, 700, 800, 900, 1100, 1300, 1500, 1700, 1900}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i, w := range want {
		if got[i] != time.Duration(w)*time.Millisecond {
			t.Fatalf("%v, want ms %v", got, want)
		}
	}
	// a pace quicker than the first repeats is the pace from the start
	if n := len(run(50*time.Millisecond, 100)); n != 20 {
		t.Fatalf("20 a second: %d in a second", n)
	}
	// a new picture goes at once, and so does the next turn when the encoder gave nothing for it
	s := still{every: time.Second, n: 50, at: at}
	if !s.skip(at.Add(time.Millisecond)) {
		t.Fatal("a repeat was not held back")
	}
	s.owe()
	if s.skip(at.Add(2*time.Millisecond)) || s.skip(at.Add(3*time.Millisecond)) {
		t.Fatal("a new picture was held back")
	}
	if s.sent(at.Add(4 * time.Millisecond)); s.n != 0 {
		t.Fatal("the repeats of the new picture do not begin at 0")
	}
	if stillEvery(0) != 0 || stillEvery(-1) != 0 || stillEvery(1) != time.Second {
		t.Fatal("stillEvery")
	}
}

// once: a source that gives one picture, and another each time `more` says so.
type once struct {
	f    *media.Frame
	more atomic.Int64
}

func (o *once) Name() string     { return "once" }
func (o *once) Size() (int, int) { return o.f.W, o.f.H }
func (o *once) Close() error     { return nil }
func (o *once) Next(d time.Duration) (*media.Frame, error) {
	if o.more.Load() > 0 {
		o.more.Add(-1)
		return o.f, nil
	}
	time.Sleep(d)
	return nil, nil
}

type namedEnc struct {
	*synth.FakeEncoder
	name string
	keys *atomic.Int64
	all  *atomic.Int64
}

func (e namedEnc) Name() string { return e.name }
func (e namedEnc) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	out, err := e.FakeEncoder.Encode(f)
	e.all.Add(1)
	if out != nil && out.Key {
		e.keys.Add(1)
	}
	return out, err
}

// The capture loop itself: with the option a still picture is encoded a few times a second, a key frame
// that is asked for and a new picture go at once; without it, and with another encoder, nothing changed.
func TestAStillScreenIsNotEncodedAtEveryTurn(t *testing.T) {
	for _, c := range []struct {
		name, enc string
		fps       int
		paced     bool
	}{
		{"paced", softwareH264, 1, true},
		{"off", softwareH264, 0, false},
		{"a hardware encoder", "mf-h264-hw", 1, false},
		{"the built-in VP8", "vp8-go", 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var keys, all atomic.Int64
			src := &once{f: media.NewFrame(64, 64)}
			src.more.Store(1)
			w := watch(t, func(cfg *Config) {
				cfg.FPS, cfg.StillFPS = 30, c.fps
				cfg.NewSource = func() (FrameSource, error) { return src, nil }
				cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
					return namedEnc{synth.NewFakeEncoder(media.H264, ec), c.enc, &keys, &all}, nil
				}
			})
			x := w.x
			go x.pace.Run(x.ctx.Done(), func(*rtp.Packet) {})
			rdy, start, done := make(chan ready, 1), make(chan *packetize.Packetizer, 1), make(chan struct{})
			pz, err := packetize.New(media.H264, 1, 1)
			if err != nil {
				t.Fatal(err)
			}
			start <- pz
			go x.captureLoop(rdy, start, done)
			defer func() { x.cancel(errors.New("over")); <-done }()
			time.Sleep(1500 * time.Millisecond)
			n := all.Load()
			if !c.paced {
				if n < 25 {
					t.Fatalf("%d pictures in 1.5 s: held back", n)
				}
				return
			}
			if n < 5 || n > 11 {
				t.Fatalf("%d pictures in 1.5 s, want the first and up to 9 repeats", n)
			}
			// now one a second: what is asked for does not wait for it
			k := keys.Load()
			t0 := time.Now()
			x.forceKey(t0)
			for keys.Load() == k {
				if time.Since(t0) > 300*time.Millisecond {
					t.Fatal("a key frame waited for the pace")
				}
				time.Sleep(time.Millisecond)
			}
			n = all.Load()
			src.more.Store(1)
			t0 = time.Now()
			for all.Load() == n {
				if time.Since(t0) > 300*time.Millisecond {
					t.Fatal("a new picture waited for the pace")
				}
				time.Sleep(time.Millisecond)
			}
			x.mu.Lock()
			skipped := x.st.StillSkipped
			x.mu.Unlock()
			if skipped == 0 {
				t.Fatal("the pictures held back were not counted")
			}
		})
	}
}

// Another screen whose picture is made smaller: the state says the picture's size, the list says the screen's,
// and a click lands where it was aimed on the screen.
func TestASmallerPictureInTheInputLoop(t *testing.T) {
	r := newScreenLoop(t)
	r.last(1)
	if !r.x.handScreen(screenMsg{v: viewOf(2, 2, 2, 2), w: 160, h: 90, fw: 320, fh: 180, ts: 9000}) {
		t.Fatal("not taken")
	}
	st, l := r.last(2)
	if st.W != 160 || st.H != 90 || st.Gen != 2 {
		t.Fatalf("%+v", st)
	}
	if o, ok := l.Find(l.Shown); !ok || o.W != 320 || o.H != 180 {
		t.Fatalf("%+v", l)
	}
	if x, y, ok := r.move(2); !ok || x != 320+10 || y != 14 {
		t.Fatalf("(5, 7) of the half picture landed at %d,%d (%v), want 330,14", x, y, ok)
	}
	// the screen changes size and the picture does not
	r.x.tellInput(160, 90, 240, 135)
	st, _ = r.last(3)
	if st.W != 160 || st.Gen != 3 {
		t.Fatalf("%+v", st)
	}
	if x, y, ok := r.move(3); !ok || x != 320+8 || y != 11 {
		t.Fatalf("landed at %d,%d (%v), want 328,11", x, y, ok)
	}
}
