// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// failAfter: a source that gives n pictures and then fails (n < 0: never a picture, never an error).
type failAfter struct {
	streamer.FrameSource
	n     int
	given atomic.Int64
}

func (s *failAfter) Next(d time.Duration) (*media.Frame, error) {
	if s.n < 0 {
		time.Sleep(d)
		return nil, nil
	}
	if int(s.given.Load()) >= s.n {
		return nil, errors.New("desktop duplication: access lost")
	}
	f, err := s.FrameSource.Next(d)
	if f != nil {
		s.given.Add(1)
	}
	return f, err
}

// A session that ended closes its source, however it ended, while the streamer goes on: on a real PC that
// lets the display go off again (package screen).
func TestProductTheSourceIsClosedWhenTheSessionEnds(t *testing.T) {
	for _, ends := range []string{"the server stops it", "the encoder does not open"} {
		t.Run(ends, func(t *testing.T) {
			closed := make(chan struct{})
			r := newPrigWith(t, func(cfg *streamer.Config) {
				cfg.NewSource = func() (streamer.FrameSource, error) {
					return &closes{FrameSource: synth.NewSource(320, 180, 30, "video"), closed: closed}, nil
				}
				if ends == "the encoder does not open" {
					cfg.NewEncoder = func(byte, media.EncoderConfig) (media.Encoder, error) { return nil, errors.New("none") }
				}
			})
			r.start()
			r.grant(r.fields("screen"))
			if ends == "the server stops it" {
				r.running()
				select {
				case <-closed:
					t.Fatal("closed while the session runs")
				default:
				}
				_ = r.srv.Write(pcctl.TypeStop, []byte("closed"))
			}
			select {
			case <-closed:
			case <-time.After(8 * time.Second):
				t.Fatal("the source is still open")
			}
		})
	}
}

type closes struct {
	streamer.FrameSource
	closed chan struct{}
}

func (s *closes) Close() error { close(s.closed); return s.FrameSource.Close() }

func waitWhy(t *testing.T, tr interface{ Why() string }, prefix string) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if w := tr.Why(); strings.HasPrefix(w, prefix) {
			return w
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the tracker never said %q (says %q)", prefix, tr.Why())
	return ""
}

// A session that sent frames and THEN lost its source is filed as a lost
// source (held, never doubled), not as a capture failure (doubled to 15 min).
func TestProductASourceLostAfterFramesIsNotACaptureFailure(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NewSource = func() (streamer.FrameSource, error) {
			return &failAfter{FrameSource: synth.NewSource(320, 180, 30, "video"), n: 15}, nil
		}
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	r.stopped("source:")
	waitWhy(t, tr, "capture: a session lost its source after it had sent frames")
	if tr.Word().Ready {
		t.Fatal("still ready after the source was lost")
	}
}

// A source that opens and never gives a picture, with no error, neither
// proved nor failed: such a PC stayed ready for ever. A session that ends after the source was
// asked for NoPictureAfter with no picture at all is filed as a capture failure.
func TestProductASourceThatNeverGivesAPictureIsACaptureFailure(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NoPictureAfter = 300 * time.Millisecond
		cfg.NewSource = func() (streamer.FrameSource, error) {
			return &failAfter{FrameSource: synth.NewSource(320, 180, 30, "video"), n: -1}, nil
		}
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	time.Sleep(600 * time.Millisecond)
	if !tr.Word().Ready {
		t.Fatalf("judged while the session still ran: %q", tr.Why())
	}
	_ = r.srv.Write(pcctl.TypeStop, []byte("no frames from the PC"))
	why := waitWhy(t, tr, "capture: a session ended with: the source opened and gave no picture")
	if tr.Word().Ready {
		t.Fatalf("still ready (%s)", why)
	}
}

// ... and a session that ended before the source had been asked that long says nothing either
// way (a person who closes the window at once is not a broken PC), as does one that got a picture.
func TestProductAShortSessionWithNoPictureIsNotJudged(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NoPictureAfter = time.Hour
		cfg.NewSource = func() (streamer.FrameSource, error) {
			return &failAfter{FrameSource: synth.NewSource(320, 180, 30, "video"), n: -1}, nil
		}
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	time.Sleep(300 * time.Millisecond)
	_ = r.srv.Write(pcctl.TypeStop, []byte("closed"))
	time.Sleep(700 * time.Millisecond)
	tr.Refresh()
	if !tr.Word().Ready {
		t.Fatalf("a short session with no picture was judged: %q", tr.Why())
	}
}
