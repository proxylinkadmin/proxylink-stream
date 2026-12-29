// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

func TestThePaceOfAStillPicture(t *testing.T) {
	const turn = time.Second / 30
	at := time.Now()
	// settled: from the n-th picture that comes out the encoder says so; result: the turns with a picture
	run := func(fps, turns, settled int) (sent []int) {
		s := still{every: stillEvery(fps), turn: turn}
		s.owe()
		for i := 0; i < turns; i++ {
			if now := at.Add(time.Duration(i) * turn); !s.skip(now) {
				sent = append(sent, i)
				s.sent(now, len(sent) >= settled)
			}
		}
		return
	}
	for _, c := range []struct {
		fps, settled int
		want         string
	}{
		{15, 4, "[0 1 2 3 5 7 9 11]"},
		{15, 1, "[0 2 4 6 8 10]"},
		{5, 2, "[0 1 7]"},
		{15, 99, "[0 1 2 3 4 5 6 7 8 9 10 11]"}, // never settled: at every turn, as without the option
		{0, 1, "[0 1 2 3 4 5 6 7 8 9 10 11]"},
	} {
		if got := fmt.Sprint(run(c.fps, 12, c.settled)); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
	s := still{every: time.Second, turn: turn, settled: true, at: at}
	if !s.skip(at.Add(time.Millisecond)) {
		t.Fatal("a repeat was not held back")
	}
	s.owe()
	if s.calm() || s.skip(at.Add(2*time.Millisecond)) || s.skip(at.Add(3*time.Millisecond)) {
		t.Fatal("a new picture was held back")
	}
	if stillEvery(0) != 0 || stillEvery(-1) != 0 || stillEvery(1) != time.Second {
		t.Fatal("stillEvery")
	}
}

// once: a source that gives one picture, and another each time `more` says so.
type once struct {
	f    *media.Frame
	more atomic.Int64
	wake chan struct{} // not nil: Next waits for it, as Windows' duplication does
}

func (o *once) Name() string {
	if o.wake != nil {
		return "dxgi"
	}
	return "once"
}
func (o *once) Size() (int, int) { return o.f.W, o.f.H }
func (o *once) Close() error     { return nil }
func (o *once) Next(d time.Duration) (*media.Frame, error) {
	if o.more.Load() > 0 {
		o.more.Add(-1)
		return o.f, nil
	}
	select {
	case <-time.After(d):
		return nil, nil
	case <-o.wake: // nil: never
		return o.f, nil
	}
}

type namedEnc struct {
	*synth.FakeEncoder
	name string
	keys *atomic.Int64
	all  *atomic.Int64
	said *atomic.Int64 // Unchanged was asked and gave a picture; nil: it never gives one
	last *atomic.Int64 // when Encode was called last, in ns
}

func (e namedEnc) Unchanged(at time.Time) *media.EncodedFrame {
	if e.said == nil {
		return nil
	}
	e.said.Add(1)
	return &media.EncodedFrame{Codec: media.H264, Data: []byte{0, 0, 0, 1, 0x41, 0x9a}, Settled: true, Captured: at}
}

func (e namedEnc) Name() string { return e.name }
func (e namedEnc) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	out, err := e.FakeEncoder.Encode(f)
	if e.last != nil {
		e.last.Store(time.Now().UnixNano())
	}
	if out != nil {
		out.Settled = e.all.Load() >= 4
	}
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
					return namedEnc{synth.NewFakeEncoder(media.H264, ec), c.enc, &keys, &all, nil, nil}, nil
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
			if n < 5 || n > 13 {
				t.Fatalf("%d pictures in 1.5 s, want the first and a few repeats", n)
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

// The whole of it: a still screen costs no encoding at all, the server still gets 15 pictures a second, and a
// change goes to the encoder when it happens and not at the loop's next turn.
func TestAStillScreenCostsNoEncodingAndAChangeIsNotLate(t *testing.T) {
	var keys, all, said, last atomic.Int64
	src := &once{f: media.NewFrame(64, 64), wake: make(chan struct{})}
	src.more.Store(1)
	w := watch(t, func(cfg *Config) {
		cfg.FPS, cfg.StillFPS = 30, 15
		cfg.NewSource = func() (FrameSource, error) { return src, nil }
		cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
			return namedEnc{synth.NewFakeEncoder(media.H264, ec), softwareH264, &keys, &all, &said, &last}, nil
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
	time.Sleep(500 * time.Millisecond)
	n, m := all.Load(), said.Load()
	time.Sleep(2 * time.Second)
	if all.Load() != n || n < 5 {
		t.Fatalf("%d encoded at first, %d more while nothing changed", n, all.Load()-n)
	}
	if d := said.Load() - m; d < 24 || d > 33 {
		t.Fatalf("%d pictures in 2 s, want 30", d)
	}
	var waits []time.Duration
	for i := 0; i < 20; i++ {
		time.Sleep(time.Duration(70+7*i) * time.Millisecond)
		t0 := time.Now()
		src.wake <- struct{}{}
		time.Sleep(20 * time.Millisecond)
		waits = append(waits, time.Unix(0, last.Load()).Sub(t0))
	}
	// Waiting for the next turn would take 17 ms in the middle, 33 at most. The middle one, not the slowest: this
	// server is busy with other things too.
	slices.Sort(waits)
	if m := waits[10]; m < 0 || m > 8*time.Millisecond {
		t.Fatalf("the changes waited %v for the encoder", waits)
	}
	t.Logf("20 changes were at the encoder after %v (the middle one), %v (the slowest)", waits[10], waits[19])
	k := keys.Load()
	t0 := time.Now()
	x.forceKey(t0)
	for keys.Load() == k {
		if time.Since(t0) > 200*time.Millisecond {
			t.Fatal("a key frame waited for the pace")
		}
		time.Sleep(time.Millisecond)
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
