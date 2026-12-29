// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pion/rtp"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// sameEnc notes when a picture came in, and whether it was said to be the last one once more.
type sameEnc struct {
	*synth.FakeEncoder
	mu         sync.Mutex
	fresh, old []time.Time
}

func (e *sameEnc) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	e.mu.Lock()
	if f.Same {
		e.old = append(e.old, time.Now())
	} else {
		e.fresh = append(e.fresh, time.Now())
	}
	e.mu.Unlock()
	return e.FakeEncoder.Encode(f)
}

// While the screen changes all the time it is encoded MoveFPS times a second, without the option at every turn; a
// change after a rest goes at once; and only a repeat is said to be one.
func TestAMovingScreenIsLimited(t *testing.T) {
	for _, c := range []struct{ fps, least, most int }{{0, 25, 46}, {10, 12, 17}} {
		src := &once{f: media.NewFrame(64, 64)}
		src.more.Store(1 << 40)
		var enc *sameEnc
		w := watch(t, func(cfg *Config) {
			cfg.FPS, cfg.MoveFPS = 30, c.fps
			cfg.NewSource = func() (FrameSource, error) { return src, nil }
			cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
				enc = &sameEnc{FakeEncoder: synth.NewFakeEncoder(media.H264, ec)}
				return enc, nil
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
		<-rdy
		time.Sleep(1500 * time.Millisecond)
		enc.mu.Lock()
		n, repeats := len(enc.fresh), len(enc.old)
		enc.mu.Unlock()
		if n < c.least || n > c.most || repeats != 0 {
			t.Errorf("limit %d: %d new pictures and %d repeats in 1.5 s, want %d to %d and none", c.fps, n, repeats, c.least, c.most)
		}
		src.more.Store(0)
		time.Sleep(300 * time.Millisecond)
		enc.mu.Lock()
		n, repeats = len(enc.fresh), len(enc.old)
		enc.mu.Unlock()
		if repeats == 0 {
			t.Errorf("limit %d: no repeat of a still picture was said to be one", c.fps)
		}
		at := time.Now()
		src.more.Store(1)
		time.Sleep(200 * time.Millisecond)
		enc.mu.Lock()
		if len(enc.fresh) != n+1 {
			t.Errorf("limit %d: %d new pictures of one change", c.fps, len(enc.fresh)-n)
		} else if d := enc.fresh[n].Sub(at); d > 90*time.Millisecond {
			t.Errorf("limit %d: a change after a rest waited %v", c.fps, d)
		}
		enc.mu.Unlock()
		x.cancel(errors.New("over"))
		<-done
	}
}

type pacedEnc struct{ *synth.FakeEncoder }

func (pacedEnc) Paced() bool { return true }

// The option decides for every encoder; without it only one that asks for it is held to what the PC can afford.
func TestWhoseLimitCounts(t *testing.T) {
	plain := synth.NewFakeEncoder(media.H264, media.EncoderConfig{W: 64, H: 64, FPS: 30, BitrateBps: 1e6})
	a := &afford{most: 30, procs: 2, cost: 20 * time.Millisecond}
	for _, c := range []struct {
		set  int
		enc  media.Encoder
		want float64
	}{{0, plain, 0}, {10, plain, 10}, {0, pacedEnc{plain}, 20}, {10, pacedEnc{plain}, 10}, {-1, pacedEnc{plain}, 0}} {
		if got := moveFPS(c.set, c.enc, a); got != c.want {
			t.Errorf("set %d, %T: %v, want %v", c.set, c.enc, got, c.want)
		}
	}
}

// PCs as they were measured: the limit finds its place within seconds and stays there, a rest does
// not count, and the pictures a second are what it says.
func TestThePicturesFollowWhatThePCCanAfford(t *testing.T) {
	const turn = time.Second / 30
	for _, c := range []struct {
		name        string
		procs       int
		cost        time.Duration
		least, most float64 // new pictures a second
	}{
		{"a VM with 2 processors, a scrolling page at 1080", 2, 27 * time.Millisecond, 13, 16},
		{"the same, a film at 1440", 2, 100 * time.Millisecond, 11, 13},
		{"a VM with 4 processors, a scrolling page", 4, 27 * time.Millisecond, 28, 31},
		{"a strong PC", 24, 30 * time.Millisecond, 29, 31},
		{"a picture that costs next to nothing", 2, 100 * time.Microsecond, 29, 31},
		{"nobody says what it costs", 24, 0, 14, 16},
	} {
		var used time.Duration
		a := &afford{most: 30, procs: c.procs, used: func() time.Duration { return used }}
		var m moveLimit
		now, n := time.Unix(1000, 0), 0
		for i := 0; i < 30*30; i++ {
			now = now.Add(turn)
			if c.cost > 0 { // 0: the system says nothing, not even of what runs beside the pictures
				used += 100 * time.Microsecond
			}
			if i >= 300 && i < 450 {
				continue // five seconds of rest
			}
			if m.soon(a.fps(moveShare), turn, now) {
				continue
			}
			m.took(a.fps(moveShare), now)
			used += c.cost
			a.picture(now)
			if i >= 600 {
				n++
			}
		}
		if got := float64(n) / 10; got < c.least || got > c.most {
			t.Errorf("%s: %.1f new pictures a second, want %v to %v (limit %.1f, a picture %v)", c.name, got, c.least, c.most, a.fps(moveShare), a.cost)
		}
	}
}

func TestAfterARestNothingWaits(t *testing.T) {
	const turn = time.Second / 30
	var m moveLimit
	now := time.Unix(1000, 0)
	for _, rest := range []time.Duration{time.Hour, 100 * time.Millisecond, time.Second} {
		now = now.Add(rest)
		if m.soon(12, turn, now) {
			t.Fatalf("a change after a rest of %v waits", rest)
		}
		m.took(12, now)
		if !m.soon(12, turn, now.Add(turn)) {
			t.Fatal("the change right after it does not")
		}
	}
}

type player struct {
	media.Encoder
	on bool
}

func (p player) Playing() bool { return p.on }

func TestAFilmIsWaitedFor(t *testing.T) {
	const turn = 33 * time.Millisecond
	for _, c := range []struct {
		enc   media.Encoder
		since time.Duration
		want  time.Duration
	}{
		{nil, 0, turn / 2},
		{player{on: false}, 0, turn / 2},
		{player{on: true}, 70 * time.Millisecond, 3 * turn / 2},
		{player{on: true}, time.Second, turn / 2},
	} {
		if got := waitFor(c.enc, turn, c.since); got != c.want {
			t.Errorf("%v since %v: %v, not %v", c.enc, c.since, got, c.want)
		}
	}
}

func TestAFilmMayTakeMore(t *testing.T) {
	a := &afford{most: 30, procs: 2, cost: 33 * time.Millisecond}
	film, page := a.fps(shareOf(player{on: true})), a.fps(shareOf(player{on: false}))
	if film < 15 || film > 15.5 || page > 12.5 {
		t.Errorf("33 ms a picture on two processors: %.1f a second of a film, %.1f of a page", film, page)
	}
}
