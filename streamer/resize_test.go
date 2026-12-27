// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// sizes: a source that gives `each` pictures at every size in turn (the last size for ever).
type sizes struct {
	mu   sync.Mutex
	srcs []*synth.Source
	each int
	n    int
	plan [][3]int // when set: w, h and how many pictures, in turn (instead of each)
	ps   map[[2]int]*synth.Source
}

func newSizes(each int, wh ...[2]int) *sizes {
	s := &sizes{each: each}
	for _, x := range wh {
		s.srcs = append(s.srcs, synth.NewSource(x[0], x[1], 30, "video"))
	}
	return s
}

func (s *sizes) cur() *synth.Source {
	if s.plan != nil {
		n := s.n
		for _, p := range s.plan {
			if n < p[2] {
				if s.ps == nil {
					s.ps = map[[2]int]*synth.Source{}
				}
				k := [2]int{p[0], p[1]}
				if s.ps[k] == nil {
					s.ps[k] = synth.NewSource(p[0], p[1], 30, "video")
				}
				return s.ps[k]
			}
			n -= p[2]
		}
	}
	i := s.n / s.each
	if i >= len(s.srcs) {
		i = len(s.srcs) - 1
	}
	return s.srcs[i]
}
func (s *sizes) Name() string { return "sizes" }
func (s *sizes) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur().Size()
}
func (s *sizes) Close() error { return nil }
func (s *sizes) Next(d time.Duration) (*media.Frame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.cur().Next(d)
	if f != nil {
		s.n++
	}
	return f, err
}

// encoders: every encoder the session made, with the config it was made with.
type encoders struct {
	mu   sync.Mutex
	cfgs []media.EncoderConfig
	pref []byte
	fail func(n int) error
}

func (e *encoders) make(pref byte, c media.EncoderConfig) (media.Encoder, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfgs = append(e.cfgs, c)
	e.pref = append(e.pref, pref)
	if e.fail != nil {
		if err := e.fail(len(e.cfgs)); err != nil {
			return nil, err
		}
	}
	return synth.NewFakeEncoder(media.H264, c), nil
}

func (e *encoders) made() []media.EncoderConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]media.EncoderConfig(nil), e.cfgs...)
}

// A screen size change goes on in the SAME session: no Stop, no second hello, a new encoder at the
// new size with the rate the session uses now, the input state with the new size and a new
// generation, and the counters say so.
func TestAResizeContinuesTheSession(t *testing.T) {
	encs := &encoders{}
	src := newSizes(45, [2]int{320, 180}, [2]int{640, 360})
	var hellos atomic.Int64
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
		cfg.NewEncoder = encs.make
		cfg.StartBps = 1_500_000
		cfg.MinBps, cfg.MaxBps = 150_000, 4_000_000
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box)) // the size is said in the input state, and only a session with input says one
	typ, p := r.next(pcctl.TypeHello)
	hellos.Add(1)
	var h pcctl.Hello
	if err := json.Unmarshal(p, &h); err != nil || h.W != 320 || h.H != 180 {
		t.Fatalf("hello %s %v", p, typ)
	}
	_ = r.srv.Write(pcctl.TypeGo, nil)
	time.Sleep(200 * time.Millisecond) // after the session's own start rate
	_ = r.srv.Write(pcctl.TypeRate, pcctl.U32(2_000_000))
	var first pcctl.InputState
	var resized pcctl.InputState
	var st streamer.Stats
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && (resized.W == 0 || st.Resizes == 0 || st.W != 640) {
		typ, p := r.next(pcctl.TypeInputState, pcctl.TypeStats, pcctl.TypeStop, pcctl.TypeHello)
		switch typ {
		case pcctl.TypeStop:
			t.Fatalf("the session stopped: %s", p)
		case pcctl.TypeHello:
			t.Fatal("a second hello")
		case pcctl.TypeInputState:
			var s pcctl.InputState
			if err := json.Unmarshal(p, &s); err != nil {
				t.Fatal(err)
			}
			if first.W == 0 {
				first = s
			} else if s.W == 640 {
				resized = s
			}
		case pcctl.TypeStats:
			_ = json.Unmarshal(p, &st)
		}
	}
	if first.W != 320 || first.H != 180 {
		t.Fatalf("first state %+v", first)
	}
	if resized.H != 360 || resized.Gen == first.Gen {
		t.Fatalf("state after the resize %+v (before %+v)", resized, first)
	}
	if st.Resizes != 1 || st.W != 640 || st.H != 360 {
		t.Fatalf("stats: resizes %d, %dx%d", st.Resizes, st.W, st.H)
	}
	m := encs.made()
	if len(m) != 2 || m[1].W != 640 || m[1].H != 360 {
		t.Fatalf("encoders %+v", m)
	}
	if m[1].BitrateBps != 2_000_000*9/10 {
		t.Fatalf("the new encoder starts at %d, not the session's rate now", m[1].BitrateBps)
	}
	if encs.pref[1] != pcctl.CodecH264 {
		t.Fatalf("the new encoder was asked for codec %d, not the one in use", encs.pref[1])
	}
	if st.EncBps != 2_000_000*9/10 {
		t.Fatalf("enc_bps %d", st.EncBps)
	}
}

// The visible rate: target and encoded kbps over the session's seconds.
func TestStatsSayTheRate(t *testing.T) {
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return synth.NewSource(320, 180, 30, "video"), nil }
		cfg.StartBps, cfg.MinBps, cfg.MaxBps = 1_000_000, 150_000, 4_000_000
	})
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	time.Sleep(200 * time.Millisecond) // after the session's own start rate
	_ = r.srv.Write(pcctl.TypeRate, pcctl.U32(3_000_000))
	var st streamer.Stats
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		_ = r.srv.Write(pcctl.TypeAlive, nil)
		_, p := r.next(pcctl.TypeStats)
		_ = json.Unmarshal(p, &st)
		if st.TargetKbps.Max == 3000 && st.TargetKbps.Last == 3000 && st.EncodedKbps.Max > 0 {
			break
		}
	}
	if st.TargetKbps.Max != 3000 || st.TargetKbps.Min > 3000 || st.EncBps != 2_700_000 || st.EncodedKbps.Max <= 0 {
		t.Fatalf("target %+v encoded %+v enc_bps %d", st.TargetKbps, st.EncodedKbps, st.EncBps)
	}
}

// A screen that keeps showing new sizes ends the session (bounded). It is the person's doing (or a
// rotation), not a broken PC: the PC is NOT held off the stream for it.
func TestAFlappingScreenEndsTheSessionWithoutAHold(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	var wh [][2]int
	for i := 0; i < streamer.MaxResizesPerMinute+3; i++ {
		wh = append(wh, [2]int{320 + 2*i, 180})
	}
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NewSource = func() (streamer.FrameSource, error) { return newSizes(3, wh...), nil }
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	r.stopped("changed size more than")
	time.Sleep(300 * time.Millisecond)
	if why := tr.Why(); strings.HasPrefix(why, "capture") || strings.HasPrefix(why, "encoder") {
		t.Fatalf("held off for a flapping screen: %q", why)
	}
	if !tr.Word().Ready {
		t.Fatalf("not ready after a flapping screen: %+v (%s)", tr.Word(), tr.Why())
	}
}

// Sizes that pass within ResizeSettle cost no encoder: the input loop hears each (so a click aimed
// at either picture is refused), the session goes on at the size that lasted.
func TestAPassingSizeMakesNoEncoder(t *testing.T) {
	encs := &encoders{}
	src := newSizes(45, [2]int{320, 180}, [2]int{640, 360})
	src.each = 0
	src.plan = [][3]int{{320, 180, 45}, {640, 360, 3}, {320, 180, 1 << 30}}
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
		cfg.NewEncoder = encs.make
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
	var seen []int
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !(len(seen) >= 3 && seen[len(seen)-1] == 320 && contains(seen, 640)) {
		typ, p := r.next(pcctl.TypeInputState, pcctl.TypeStop)
		if typ == pcctl.TypeStop {
			t.Fatalf("stopped: %s", p)
		}
		var s pcctl.InputState
		_ = json.Unmarshal(p, &s)
		if len(seen) == 0 || seen[len(seen)-1] != s.W {
			seen = append(seen, s.W)
		}
	}
	if len(seen) < 3 || seen[0] != 320 || !contains(seen, 640) || seen[len(seen)-1] != 320 {
		t.Fatalf("sizes the input loop announced: %v", seen)
	}
	time.Sleep(ResizeWait)
	if m := encs.made(); len(m) != 1 {
		t.Fatalf("encoders made for a passing size: %+v", m)
	}
}

const ResizeWait = 2 * streamer.ResizeSettle

func contains(v []int, x int) bool {
	for _, y := range v {
		if y == x {
			return true
		}
	}
	return false
}

// The input loop hears the new size BEFORE the new encoder is made: while the encoder is still
// being built (slow on real hardware), the PC already announces the new size and generation, so a
// click aimed at the old picture is refused as stale instead of landing at the old proportion on
// the new screen.
func TestTheInputHearsTheSizeBeforeTheEncoderIsBuilt(t *testing.T) {
	building := make(chan struct{})
	release := make(chan struct{})
	encs := &encoders{}
	src := newSizes(45, [2]int{320, 180}, [2]int{640, 360})
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
		cfg.NewEncoder = func(pref byte, c media.EncoderConfig) (media.Encoder, error) {
			// the build is blocked OUTSIDE the encoders' lock (made() must still answer)
			if len(encs.made()) == 1 {
				encs.mu.Lock()
				encs.cfgs = append(encs.cfgs, c)
				encs.pref = append(encs.pref, pref)
				encs.mu.Unlock()
				close(building)
				<-release
				return synth.NewFakeEncoder(media.H264, c), nil
			}
			return encs.make(pref, c)
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
	var first pcctl.InputState
	for first.W == 0 {
		_, p := r.next(pcctl.TypeInputState)
		_ = json.Unmarshal(p, &first)
	}
	select {
	case <-building:
	case <-time.After(6 * time.Second):
		t.Fatal("no second encoder was asked for")
	}
	// the encoder is being built: the new size and a new generation are already out
	deadline := time.Now().Add(3 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("the input loop did not announce the new size while the encoder was built")
		}
		_, p := r.next(pcctl.TypeInputState)
		var s pcctl.InputState
		_ = json.Unmarshal(p, &s)
		if s.W == 640 && s.H == 360 {
			if s.Gen == first.Gen {
				t.Fatalf("the generation did not move on: %+v", s)
			}
			break
		}
	}
	close(release)
}

// The state is sent once more shortly after a size change (a dropped note would leave the page
// without the size for good).
func TestTheStateIsSentAgainAfterAResize(t *testing.T) {
	src := newSizes(45, [2]int{320, 180}, [2]int{640, 360})
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
	var at []time.Time
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && len(at) < 2 {
		_, p := r.next(pcctl.TypeInputState)
		var s pcctl.InputState
		_ = json.Unmarshal(p, &s)
		if s.W == 640 {
			at = append(at, time.Now())
		}
	}
	if len(at) < 2 {
		t.Fatal("the state with the new size was sent only once")
	}
	if d := at[1].Sub(at[0]); d < streamer.StateAgainAfterResize/2 {
		t.Fatalf("the second state came after %s", d)
	}
}

// A view-only session goes on through a size change too, and still says nothing about input: no
// input state with the new size (the server asked for none and counts each one as unexpected).
func TestAViewOnlyResizeSaysNoInputState(t *testing.T) {
	src := newSizes(45, [2]int{320, 180}, [2]int{640, 360})
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.NewSource = func() (streamer.FrameSource, error) { return src, nil }
	})
	r.start()
	r.grant(r.fields("screen"))
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
	var st streamer.Stats
	var resizedAt time.Time
	deadline := time.Now().Add(7 * time.Second)
	// past the resize and past the second state a session with input would send after it
	for time.Now().Before(deadline) && (resizedAt.IsZero() || time.Since(resizedAt) < 2*streamer.StateAgainAfterResize) {
		typ, p := r.next(pcctl.TypeInputState, pcctl.TypeAck, pcctl.TypeClipText, pcctl.TypeStats, pcctl.TypeStop)
		switch typ {
		case pcctl.TypeStop:
			t.Fatalf("the session stopped: %s", p)
		case pcctl.TypeStats:
			_ = json.Unmarshal(p, &st)
			_ = r.srv.Write(pcctl.TypeRate, pcctl.U32(1_500_000)) // the PC ends a session the server is silent in
			if resizedAt.IsZero() && st.Resizes > 0 && st.W == 640 {
				resizedAt = time.Now()
			}
		default:
			t.Fatalf("a view-only session wrote an input message (type %q): %s", typ, p)
		}
	}
	if resizedAt.IsZero() {
		t.Fatalf("the screen did not change size in the session (stats: resizes %d, %dx%d)", st.Resizes, st.W, st.H)
	}
}

// No encoder at the new size: the session ends as a lost source after frames, not as an encoder
// failure (the encoder was proved at the old size).
func TestAResizeWithNoEncoderEndsAsALostSource(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	encs := &encoders{fail: func(n int) error {
		if n > 1 {
			return errors.New("MFT: no transform for that size")
		}
		return nil
	}}
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NewSource = func() (streamer.FrameSource, error) {
			return newSizes(10, [2]int{320, 180}, [2]int{640, 360}), nil
		}
		cfg.NewEncoder = encs.make
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	_, p := r.next(pcctl.TypeStop)
	if !strings.Contains(string(p), "no encoder could be made") {
		t.Fatalf("stop %q", p)
	}
	waitWhy(t, tr, "capture: a session lost its source after it had sent frames")
}
