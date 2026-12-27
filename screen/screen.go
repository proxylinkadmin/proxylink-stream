// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package screen joins a capturer (BGRA from Windows) to the session's
// FrameSource (I420 for the encoders). It builds on every platform; off
// Windows capture.Open fails and so does Open here.
//
// VIEW ONLY: it reads pictures and nothing else.
package screen

import (
	"fmt"
	"runtime"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// MaxSide: a picture wider or taller than this is not a screen (and not something the encoders or
// the server take: ingest refuses a hello over 16384).
const MaxSide = 16384

type Source struct {
	cap     capture.Capturer
	f       *media.Frame
	w, h    int
	workers int
	first   *media.BGRA
	letGo   func()
	// maxPixels: a screen with more pixels than this is shown smaller (media.FitPixels). 0: never.
	maxPixels int
	scale     media.Scaler
}

// Open starts the capturer and waits up to 3 seconds for a first picture,
// because the size of the screen is only known from a picture.
//
// hold is called before the capture is opened, and what it returns once the capture is closed, or when
// this open fails: a session holds the PC's display on with it (package awake). nil: nothing is held.
//
// maxPixels: a screen with more pixels is handed out as a smaller picture (media.FitPixels), whose
// frames say the screen's own size too. 0: every screen as it is.
func Open(path string, workers, maxPixels int, hold func() (letGo func())) (*Source, error) {
	return open(capture.Open, path, workers, maxPixels, hold)
}

func open(capt func(string) (capture.Capturer, error), path string, workers, maxPixels int, hold func() func()) (_ *Source, err error) {
	letGo := func() {}
	if hold != nil {
		letGo = hold()
	}
	defer func() {
		if err != nil {
			letGo()
		}
	}()
	c, err := capt(path)
	if err != nil {
		return nil, err
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers > 4 {
			workers = 4
		}
	}
	s := &Source{cap: c, workers: workers, letGo: letGo, maxPixels: maxPixels}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pic, err := c.Next(200 * time.Millisecond)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("screen: first picture: %w", err)
		}
		if pic != nil {
			s.w, s.h = media.FitPixels(pic.W, pic.H, s.maxPixels)
			s.f = media.NewFrame(s.w, s.h)
			s.convert(pic)
			s.first = pic
			return s, nil
		}
	}
	st := c.Stats()
	c.Close()
	return nil, fmt.Errorf("screen: no picture within 3 s (path %q, desktop %q, last error %q)", st.Path, st.Desktop, st.LastError)
}

func (s *Source) Name() string { return s.cap.Name() }

// Size: the size of the last picture handed out (it changes when the screen changes resolution).
func (s *Source) Size() (int, int) { return s.w, s.h }

// Full: the size of the screen that picture shows: Size, unless it was made smaller.
func (s *Source) Full() (int, int)     { return s.f.Full() }
func (s *Source) Stats() capture.Stats { return s.cap.Stats() }

func (s *Source) Close() error {
	err := s.cap.Close()
	if s.letGo != nil {
		s.letGo()
	}
	return err
}

// Ending: the session is ending, so the screen is not opened again any more (capture.Ender). From any
// goroutine; it does not wait.
func (s *Source) Ending() {
	if e, ok := s.cap.(capture.Ender); ok {
		e.Ending()
	}
}

// Doing: the Windows call the capture is in now, "" when the capturer does not say (package doing).
func (s *Source) Doing() (string, time.Time) { return doing.Of(s.cap) }

// CaptureDesktop: the desktop the capture is attached to now ("Default", "Winlogon", ...), read
// after a picture was handed out: the desktop that picture is of. The streamer's hold after a
// change of the input desktop waits for a picture of the new one.
func (s *Source) CaptureDesktop() string { return s.cap.Stats().Desktop }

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
	if w, h := media.FitPixels(pic.W, pic.H, s.maxPixels); w != s.w || h != s.h {
		// The screen changed resolution: the session goes on at the new size. The caller sees a
		// frame of another size and makes its encoder again (streamer, captureLoop).
		if w < 2 || h < 2 || pic.W&^1 > MaxSide || pic.H&^1 > MaxSide {
			return nil, fmt.Errorf("screen: a picture of %dx%d", pic.W, pic.H)
		}
		s.w, s.h = w, h
		s.f = media.NewFrame(w, h)
	}
	s.convert(pic)
	return s.f, nil
}

// convert: the capture's picture into s.f, which is of its size or smaller (FitPixels).
func (s *Source) convert(pic *media.BGRA) {
	if s.w == pic.W&^1 && s.h == pic.H&^1 {
		s.f.FullW, s.f.FullH = 0, 0
		media.BGRAToI420Par(s.f, pic, s.workers)
		return
	}
	s.scale.Convert(s.f, pic, s.workers)
}

// Screen: the PC's screens and which one the last picture handed out is of
// (the zero View when the capturer cannot list them).
func (s *Source) Screen() screens.View {
	if c, ok := s.cap.(capture.Screens); ok {
		return c.Screen()
	}
	return screens.View{}
}

// Want: show the screen with this id (0 = the main one); seq names the wish
// (the View's Served says when it was answered). Every Source starts on the
// main screen.
func (s *Source) Want(id uint8, seq uint32) {
	if c, ok := s.cap.(capture.Screens); ok {
		c.Want(id, seq)
	}
}
