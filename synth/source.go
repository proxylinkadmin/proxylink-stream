// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package synth stands in for the screen and for a codec where neither can
// exist: on this Linux server, in the tests. It is never part of the Windows
// streamer's capture path.
//
// Source draws moving pictures with a clock strip in the
// top-left corner (a white and a black reference block,
// 26 bits of the clock in milliseconds, a 10-bit frame counter, a 4-bit
// checksum; blocks 12 px wide at 1920). FakeEncoder produces frames that have
// the outer shape of H.264 or VP8 and carry a number, a capture time and a
// checksum, so a test can tell a whole frame from a damaged one. It is NOT
// video: no decoder plays it.
package synth

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Source is a picture generator at a fixed rate.
type Source struct {
	W, H, FPS int
	// Mode: "idle" (only the strip and a small patch change), "motion" (the
	// whole picture scrolls), "wall" (4x4 tiles, each with its own movement
	// and noise: SYNTHETIC, not a camera wall).
	Mode  string
	f     *media.Frame
	n     uint32
	next  time.Time
	seed  uint32
	Clock func() time.Time
}

func NewSource(w, h, fps int, mode string) *Source {
	s := &Source{W: w &^ 1, H: h &^ 1, FPS: fps, Mode: mode, Clock: time.Now, seed: 12345}
	s.f = media.NewFrame(s.W, s.H)
	s.background()
	return s
}

func (s *Source) Name() string     { return "synthetic-" + s.Mode }
func (s *Source) Size() (int, int) { return s.W, s.H }
func (s *Source) Close() error     { return nil }
func (s *Source) rnd() uint32      { s.seed = s.seed*1664525 + 1013904223; return s.seed >> 8 }

func (s *Source) background() {
	f := s.f
	for y := 0; y < f.H; y++ {
		row := f.Y[y*f.StrideY:]
		for x := 0; x < f.W; x++ {
			row[x] = byte(40 + (x*3+y*2)/32%60)
		}
	}
	for y := 0; y < f.H/2; y++ {
		for x := 0; x < f.W/2; x++ {
			f.U[y*f.StrideC+x] = byte(110 + x*36/(f.W/2))
			f.V[y*f.StrideC+x] = byte(118 + y*20/(f.H/2))
		}
	}
}

func (s *Source) rect(x0, y0, w, h int, v byte) {
	f := s.f
	if x0 < 0 {
		w += x0
		x0 = 0
	}
	if y0 < 0 {
		h += y0
		y0 = 0
	}
	if x0+w > f.W {
		w = f.W - x0
	}
	if y0+h > f.H {
		h = f.H - y0
	}
	for y := y0; y < y0+h; y++ {
		row := f.Y[y*f.StrideY+x0 : y*f.StrideY+x0+w]
		for i := range row {
			row[i] = v
		}
	}
}

// StripBits returns the 40 bits the strip shows for clock value T (ms, 26
// bits) and counter C (10 bits). Exported for the tests of the viewer's rule.
func StripBits(T uint32, C uint32) [40]byte {
	var b [40]byte
	for i := 0; i < 26; i++ {
		b[i] = byte(T >> (25 - i) & 1)
	}
	for i := 0; i < 10; i++ {
		b[26+i] = byte(C >> (9 - i) & 1)
	}
	sum := 0
	for i := 0; i < 36; i += 4 {
		sum += int(b[i])*8 + int(b[i+1])*4 + int(b[i+2])*2 + int(b[i+3])
	}
	sum &= 15
	for i := 0; i < 4; i++ {
		b[36+i] = byte(sum >> (3 - i) & 1)
	}
	return b
}

func (s *Source) strip(now time.Time) {
	k := float64(s.W) / 1920
	bw := 12 * k
	bh := int(32*k + 0.5)
	T := uint32(now.UnixMilli() % (1 << 26))
	bits := StripBits(T, s.n&1023)
	put := func(i int, white bool) {
		v := byte(16)
		if white {
			v = 235
		}
		x0 := int(float64(i)*bw + 0.5)
		x1 := int(float64(i+1)*bw + 0.5)
		s.rect(x0, 0, x1-x0, bh, v)
	}
	put(0, true)
	put(1, false)
	for i, b := range bits {
		put(i+2, b == 1)
	}
}

func (s *Source) draw(now time.Time) {
	f := s.f
	n := int(s.n)
	switch s.Mode {
	case "motion":
		// the whole picture scrolls diagonally, 4 px a frame, with a little noise
		for y := 0; y < f.H; y++ {
			row := f.Y[y*f.StrideY:]
			base := y*2 + n*8
			for x := 0; x < f.W; x++ {
				row[x] = byte(40 + ((x*3+base)>>4)%120)
			}
		}
		for i := 0; i < 400; i++ {
			s.rect(int(s.rnd())%f.W, int(s.rnd())%f.H, 8, 8, byte(30+s.rnd()%200))
		}
	case "wall":
		tw, th := f.W/4, f.H/4
		for t := 0; t < 16; t++ {
			x0, y0 := (t%4)*tw, (t/4)*th
			// each tile at "15 frames a second": odd tiles on odd frames
			if (n+t)&1 == 1 {
				continue
			}
			s.rect(x0+2, y0+2, tw-4, th-4, byte(50+t*6))
			bx := x0 + 4 + (n*(3+t%5))%(tw-60)
			s.rect(bx, y0+th/3, 48, th/3, byte(200-t*5))
			for i := 0; i < 60; i++ {
				s.rect(x0+4+int(s.rnd())%(tw-12), y0+4+int(s.rnd())%(th-12), 4, 4, byte(40+s.rnd()%180))
			}
		}
	}
	// the 64x64 patch in the middle changes on every frame (a guard
	// against "strip fresh, picture stale")
	s.rect(f.W/2-32, f.H/2-32, 64, 64, byte(60+(n*37)%150))
	s.strip(now)
}

// Next waits for the next frame time and returns the picture. The same
// *media.Frame is reused: it is valid until the next call.
func (s *Source) Next(time.Duration) (*media.Frame, error) {
	now := s.Clock()
	if s.next.IsZero() {
		s.next = now
	}
	if d := s.next.Sub(now); d > 0 {
		time.Sleep(d)
		now = s.Clock()
	}
	s.next = s.next.Add(time.Second / time.Duration(s.FPS))
	if s.next.Before(now.Add(-200 * time.Millisecond)) {
		s.next = now // fell far behind: do not try to catch up with a burst
	}
	s.n++
	s.draw(now)
	s.f.Captured = now
	return s.f, nil
}
