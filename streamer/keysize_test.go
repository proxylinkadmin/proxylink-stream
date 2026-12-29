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
	"github.com/proxylinkadmin/proxylink-stream/screens"
	"github.com/proxylinkadmin/proxylink-stream/vp8enc"
)

// sized gives a picture of the size it is told, a new one at every turn.
type sized struct {
	mu   sync.Mutex
	w, h int
	once [2]int // the next picture only has this size
	n    int
}

func (s *sized) flash(w, h int) { s.mu.Lock(); s.once = [2]int{w, h}; s.mu.Unlock() }
func (s *sized) flashed() bool  { s.mu.Lock(); defer s.mu.Unlock(); return s.once == [2]int{} }
func (s *sized) set(w, h int)   { s.mu.Lock(); s.w, s.h = w, h; s.mu.Unlock() }
func (s *sized) Name() string   { return "sized" }
func (s *sized) Close() error   { return nil }
func (s *sized) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w, s.h
}
func (s *sized) Next(time.Duration) (*media.Frame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.w, s.h
	if s.once != [2]int{} {
		w, h, s.once = s.once[0], s.once[1], [2]int{}
	}
	f := media.NewFrame(w, h)
	for i := range f.Y {
		f.Y[i] = byte(i * i >> 7)
	}
	s.n++
	f.Y[0] = byte(s.n)
	f.Captured = time.Now()
	return f, nil
}

// keyCounter: the built-in encoder, its key frames counted by size.
type keyCounter struct {
	*vp8enc.Encoder
	size [2]int
	on   func(size [2]int)
}

func (e *keyCounter) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	ef, err := e.Encoder.Encode(f)
	if ef != nil && ef.Key {
		e.on(e.size)
	}
	return ef, err
}

type sizeRig struct {
	encs []int // key frames of each encoder, in the order they were made
	x    *sess
	src  *sized
	mu   sync.Mutex
	keys map[[2]int]int
	done chan struct{}
}

func (r *sizeRig) count(w, h int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys[[2]int{w, h}]
}

// until waits for the first key frame of a size and then long enough for a second one.
func (r *sizeRig) until(t *testing.T, w, h int) {
	t.Helper()
	for i := 0; i < 1000 && r.count(w, h) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if r.count(w, h) == 0 {
		t.Fatalf("no key frame at %dx%d", w, h)
	}
	time.Sleep(time.Second)
}

func newSizeRig(t *testing.T, w, h int) *sizeRig {
	src := &sized{w: w, h: h}
	return newSourceRig(t, src, src)
}

func newSourceRig(t *testing.T, sz *sized, src FrameSource) *sizeRig {
	r := &sizeRig{src: sz, keys: map[[2]int]int{}, done: make(chan struct{})}
	r.x = watch(t, func(cfg *Config) {
		cfg.FPS, cfg.StartBps = 30, 4_000_000
		cfg.NewSource = func() (FrameSource, error) { return src, nil }
		cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
			e, err := vp8enc.New(ec)
			if err != nil {
				return nil, err
			}
			e.SetMotion(nil)
			e.SetSharp()
			r.mu.Lock()
			defer r.mu.Unlock()
			i := len(r.encs)
			r.encs = append(r.encs, 0)
			return &keyCounter{e, [2]int{ec.W, ec.H}, func(s [2]int) { r.mu.Lock(); r.keys[s]++; r.encs[i]++; r.mu.Unlock() }}, nil
		}
	}).x
	x := r.x
	go x.pace.Run(x.ctx.Done(), func(p *rtp.Packet) { x.flight.gone(p, time.Now()) })
	rdy, start := make(chan ready, 1), make(chan *packetize.Packetizer, 1)
	pz, err := packetize.New(media.VP8, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	go x.captureLoop(rdy, start, r.done)
	<-rdy
	x.askKey(time.Now()) // the page asks before the first picture is encoded
	start <- pz
	t.Cleanup(func() { x.cancel(errors.New("over")); <-r.done })
	return r
}

// The first picture of a session and of a new size is one key frame, not two.
func TestOneKeyFrameForANewSize(t *testing.T) {
	r := newSizeRig(t, 640, 360)
	r.until(t, 640, 360)
	r.src.set(320, 180)
	r.until(t, 320, 180)
	if a, b := r.count(640, 360), r.count(320, 180); a != 1 || b != 1 {
		t.Fatalf("%d key frames at the start and %d at the new size, want 1 and 1", a, b)
	}
}

// The screen shows a larger size for a moment and the pointer moves there: the encoder of the small one stays,
// and its next key frame must stand a place outside its picture.
func TestThePointerOfAPassingLargerSize(t *testing.T) {
	r := newSizeRig(t, 640, 360)
	r.until(t, 640, 360)
	r.src.flash(1920, 1080)
	for !r.src.flashed() {
		time.Sleep(time.Millisecond)
	}
	r.x.lookAt(1919, 1079)
	time.Sleep(100 * time.Millisecond)
	n := r.count(640, 360)
	r.x.forceKey(time.Now())
	for i := 0; i < 500 && r.count(640, 360) == n; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if r.count(640, 360) == n {
		t.Fatal("no key frame after it")
	}
	if r.count(1920, 1080) != 0 {
		t.Fatal("an encoder was made for the passing size: this shows nothing")
	}
}

// monitors: the same, of a PC with two screens. A wish is answered with the first picture of that screen.
type monitors struct {
	*sized
	view screens.View
	wish chan uint8
}

func newMonitors(w, h int) *monitors {
	m := &monitors{sized: &sized{w: w, h: h}, wish: make(chan uint8, 4)}
	l := []screens.Output{{ID: 1, Main: true, W: 640, H: 360}, {ID: 2, X: 640, W: 640, H: 360}}
	m.view = screens.View{OK: true, Epoch: 1, ListSeq: 1, Shown: 1, Main: true, W: 640, H: 360, Monitors: 2, VW: 1280, VH: 360, List: l}
	return m
}

func (m *monitors) Want(id uint8, _ uint32) { m.wish <- id }
func (m *monitors) Screen() screens.View    { m.mu.Lock(); defer m.mu.Unlock(); return m.view }
func (m *monitors) Next(d time.Duration) (*media.Frame, error) {
	select {
	case id := <-m.wish:
		m.mu.Lock()
		m.view.Shown, m.view.Main, m.view.X = id, id == 1, int32(id-1)*640
		m.view.Epoch++
		m.view.Served++
		m.mu.Unlock()
	default:
	}
	return m.sized.Next(d)
}

// Another screen gets an encoder of its own, also when it has the same size, and one key frame, not two; and so
// does the first screen when it comes back.
func TestOneKeyFrameForAnotherScreen(t *testing.T) {
	src := newMonitors(640, 360)
	r := newSourceRig(t, src.sized, src)
	go func() { // the input loop's part
		for {
			select {
			case m := <-r.x.screenCh:
				close(m.done)
			case <-r.x.listCh:
			case <-r.x.ctx.Done():
				return
			}
		}
	}()
	keys := func() []int { r.mu.Lock(); defer r.mu.Unlock(); return append([]int(nil), r.encs...) }
	for i, id := range []uint8{0, 2, 1} { // 0: the screen it begins with
		if id != 0 {
			r.x.wish(id, false)
			r.x.askKey(time.Now()) // the page asks at the same moment
		}
		for n := 0; n < 1000 && (len(keys()) <= i || keys()[i] == 0); n++ {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(time.Second)
		k := keys()
		if len(k) != i+1 {
			t.Fatalf("%d encoders after %d screens", len(k), i+1)
		}
		if k[i] != 1 {
			t.Fatalf("screen %d (the %d. shown): %d key frames, want 1", src.Screen().Shown, i+1, k[i])
		}
	}
}
