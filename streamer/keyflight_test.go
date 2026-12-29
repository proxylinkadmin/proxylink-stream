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

// bigKeys gives key frames of 150 kB: 0.3 s of a line of 4 Mbit/s.
type bigKeys struct {
	*synth.FakeEncoder
	want atomic.Bool
	keys atomic.Int64
	slow time.Duration // what a key frame takes to encode
	busy atomic.Bool   // in it
}

func (e *bigKeys) RequestKeyFrame() { e.want.Store(true) }

func (e *bigKeys) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	if e.want.Swap(false) {
		e.busy.Store(true)
		time.Sleep(e.slow)
		e.keys.Add(1)
		e.busy.Store(false)
		return &media.EncodedFrame{Codec: media.VP8, Data: make([]byte, 150_000), Key: true, Captured: f.Captured}, nil
	}
	return &media.EncodedFrame{Codec: media.VP8, Data: make([]byte, 200), Captured: f.Captured}, nil
}

// While a key frame is on its way every request is answered by it; when it has landed the next one counts.
func TestOneKeyFrameAtATime(t *testing.T) {
	src := &once{f: media.NewFrame(64, 64)}
	src.more.Store(1 << 40)
	enc := &bigKeys{}
	w := watch(t, func(cfg *Config) {
		cfg.FPS, cfg.StartBps = 30, 4_000_000
		cfg.NewSource = func() (FrameSource, error) { return src, nil }
		cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
			enc.FakeEncoder = synth.NewFakeEncoder(media.VP8, ec)
			return enc, nil
		}
	})
	x := w.x
	x.pace.SetRate(2_000_000) // 0.6 s for the key frame: longer than askKey's half second
	go x.pace.Run(x.ctx.Done(), func(p *rtp.Packet) { x.flight.gone(p, time.Now()) })
	rdy, start, done := make(chan ready, 1), make(chan *packetize.Packetizer, 1), make(chan struct{})
	pz, err := packetize.New(media.VP8, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	start <- pz
	go x.captureLoop(rdy, start, done)
	<-rdy
	time.Sleep(600 * time.Millisecond)
	// the page asks 20 times a second for as long as it has no whole key frame
	begin := time.Now()
	x.askKey(begin)
	for x.flight.last.Load() == nil && time.Since(begin) < time.Second {
		time.Sleep(time.Millisecond)
	}
	for x.flight.last.Load() != nil && time.Since(begin) < 3*time.Second {
		x.askKey(time.Now())
		time.Sleep(50 * time.Millisecond)
	}
	if d := time.Since(begin); d < 500*time.Millisecond {
		t.Fatalf("the key frame left in %v: this shows nothing", d)
	}
	x.askKey(time.Now()) // sent before it arrived
	time.Sleep(100 * time.Millisecond)
	if n := enc.keys.Load(); n != 1 {
		t.Fatalf("%d key frames for one gap", n)
	}
	time.Sleep(keyLands)
	x.askKey(time.Now())
	time.Sleep(300 * time.Millisecond)
	if n := enc.keys.Load(); n != 2 {
		t.Fatalf("a request after it landed gave %d key frames in all, want 2", n)
	}
	// a change of desktop does not wait
	x.forceKey(time.Now())
	for i := 0; i < 40 && enc.keys.Load() < 3; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if n := enc.keys.Load(); n != 3 {
		t.Fatalf("forceKey: %d key frames in all, want 3", n)
	}
	x.cancel(errors.New("over"))
	<-done
}

// The first key frame of an encoder, which nobody asked for, and one that takes longer than askKey's half second:
// what is asked while it is being encoded is answered by it.
func TestNoSecondKeyFrameWhileOneIsEncoded(t *testing.T) {
	src := &once{f: media.NewFrame(64, 64)}
	src.more.Store(1 << 40)
	enc := &bigKeys{slow: 700 * time.Millisecond}
	enc.want.Store(true)
	w := watch(t, func(cfg *Config) {
		cfg.FPS, cfg.StartBps = 30, 4_000_000
		cfg.NewSource = func() (FrameSource, error) { return src, nil }
		cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
			enc.FakeEncoder = synth.NewFakeEncoder(media.VP8, ec)
			return enc, nil
		}
	})
	x := w.x
	go x.pace.Run(x.ctx.Done(), func(p *rtp.Packet) { x.flight.gone(p, time.Now()) })
	rdy, start, done := make(chan ready, 1), make(chan *packetize.Packetizer, 1), make(chan struct{})
	pz, err := packetize.New(media.VP8, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	start <- pz
	go x.captureLoop(rdy, start, done)
	<-rdy
	round := func(what string, want int64) {
		for i := 0; i < 1000 && !enc.busy.Load(); i++ {
			time.Sleep(time.Millisecond)
		}
		if !enc.busy.Load() {
			t.Fatalf("%s: no key frame begun", what)
		}
		asked := 0
		for enc.busy.Load() {
			x.askKey(time.Now())
			asked++
			time.Sleep(20 * time.Millisecond)
		}
		if asked < 5 {
			t.Fatalf("%s: asked %d times: this shows nothing", what, asked)
		}
		time.Sleep(200 * time.Millisecond) // a second one would be begun by now
		if n := enc.keys.Load(); n != want || enc.busy.Load() {
			t.Fatalf("%s: %d key frames, another one begun: %v; want %d", what, n, enc.busy.Load(), want)
		}
	}
	round("the first", 1)
	time.Sleep(time.Second)
	x.askKey(time.Now())
	round("a slow one", 2)
	x.cancel(errors.New("over"))
	<-done
}

// Which picture a repair may be made from.
func TestWhatTheViewerSurelyHas(t *testing.T) {
	var s shown
	at := time.Unix(1000, 0)
	if s.good(at) != 0 {
		t.Fatal("a picture before the first")
	}
	for n := uint64(1); n <= 100; n++ {
		s.add(n, at.Add(time.Duration(n)*100*time.Millisecond), n == 1)
	}
	now := at.Add(10 * time.Second)
	n := s.good(now)
	if n != 65 { // sent 3.5 s ago
		t.Fatalf("picture %d", n)
	}
	if s.good(now.Add(time.Second)) != 0 {
		t.Fatal("a second repair where the first did not help")
	}
	s.add(1, now, true)
	if s.good(now.Add(2*time.Second)) != 0 {
		t.Fatal("a number of the encoder before")
	}
}
