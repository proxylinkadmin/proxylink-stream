// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package screen joins a capturer (BGRA from Windows) to the session's
// FrameSource (I420 for the encoders). It builds on every platform; off
// Windows capture.Open fails and so does Open here.
//
// VIEW ONLY: it reads pictures and nothing else.
package screen

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// ErrSizeChanged ends a session: the encoders of this streamer are made for
// one picture size. The relay's viewer connects again and gets the new size.
var ErrSizeChanged = errors.New("screen: the screen changed size; the session must start again")

type Source struct {
	cap     capture.Capturer
	f       *media.Frame
	w, h    int
	workers int
	first   *media.BGRA
}

// Open starts the capturer and waits up to 3 seconds for a first picture,
// because the size of the screen is only known from a picture.
func Open(path string, workers int) (*Source, error) {
	c, err := capture.Open(path)
	if err != nil {
		return nil, err
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers > 4 {
			workers = 4
		}
	}
	s := &Source{cap: c, workers: workers}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pic, err := c.Next(200 * time.Millisecond)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("screen: first picture: %w", err)
		}
		if pic != nil {
			s.w, s.h = pic.W&^1, pic.H&^1
			s.f = media.NewFrame(s.w, s.h)
			media.BGRAToI420Par(s.f, pic, s.workers)
			s.first = pic
			return s, nil
		}
	}
	st := c.Stats()
	c.Close()
	return nil, fmt.Errorf("screen: no picture within 3 s (path %q, desktop %q, last error %q)", st.Path, st.Desktop, st.LastError)
}

func (s *Source) Name() string         { return s.cap.Name() }
func (s *Source) Size() (int, int)     { return s.w, s.h }
func (s *Source) Close() error         { return s.cap.Close() }
func (s *Source) Stats() capture.Stats { return s.cap.Stats() }

// Next: a new picture converted to I420, or nil when nothing changed.
func (s *Source) Next(timeout time.Duration) (*media.Frame, error) {
	if s.first != nil {
		// the picture Open already converted is the session's first frame
		s.first = nil
		return s.f, nil
	}
	pic, err := s.cap.Next(timeout)
	if err != nil || pic == nil {
		return nil, err
	}
	if pic.W&^1 != s.w || pic.H&^1 != s.h {
		return nil, ErrSizeChanged
	}
	media.BGRAToI420Par(s.f, pic, s.workers)
	return s.f, nil
}
