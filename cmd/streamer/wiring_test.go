// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/mfh264"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// The worker's own body (runAgent) asks the memory which encoder to take, notes "begun" before H.264 is opened, and
// passes on what each session says of its encoder. Without any of the three the rest of the memory is worth nothing.
func TestTheWorkerUsesItsMemory(t *testing.T) {
	if supportBuild {
		t.Skip("a support session keeps nothing on the PC")
	}
	defer func(f func(media.EncoderConfig, mfh264.Options) (media.Encoder, error)) { newMFH264 = f }(newMFH264)
	var opens error
	newMFH264 = func(media.EncoderConfig, mfh264.Options) (media.Encoder, error) {
		return &checkEnc{codec: media.H264}, opens
	}
	st := devkey.Store{Dir: t.TempDir()}
	// worker: one worker's life over the same store; it ends without a word, as after a crash.
	worker := func(life func(open func(what string, want media.Codec), said func(streamer.EncoderUse))) {
		t.Helper()
		ctx, end := context.WithCancel(context.Background())
		defer end()
		over := errors.New("seen enough")
		defer func() {
			if p := recover(); p != nil && p != over {
				panic(p)
			}
		}()
		noDial := func(context.Context, string) (net.Conn, error) { return nil, io.EOF }
		runAgent(ctx, st, log.New(io.Discard, "", 0), noDial, nil, map[string]string{"capture": "synth-video"}, func(c *streamer.Config) {
			life(func(what string, want media.Codec) {
				t.Helper()
				e, err := c.NewEncoder(0, media.EncoderConfig{W: 320, H: 240, FPS: 30, BitrateBps: 1_000_000})
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				defer e.Close()
				if e.Codec() != want {
					t.Errorf("%s: codec %v, want %v", what, e.Codec(), want)
				}
			}, func(u streamer.EncoderUse) { c.EncoderUsed(h264(u)) })
			panic(over) // the wiring is what is looked at; no connection is made
		})
	}
	type open = func(string, media.Codec)
	type said = func(streamer.EncoderUse)

	worker(func(open open, said said) {
		open("a new PC", media.H264)
		said(streamer.EncoderUse{Pictures: 900, Over: true})
	})
	worker(func(open open, said said) {
		open("after a good session", media.H264) // and the worker dies in it
	})
	worker(func(open open, said said) {
		open("after a worker that died with H.264", media.VP8)
	})

	st = devkey.Store{Dir: t.TempDir()}
	worker(func(open open, said said) {
		open("another new PC", media.H264)
		many := make([]float64, 20)
		for i := range many {
			many[i] = 0.4
		}
		said(streamer.EncoderUse{Pictures: 900, Over: true, Shares: many})
		open("the next session after one that was too dear", media.VP8)
	})
	worker(func(open open, said said) { open("and after a restart", media.VP8) })

	st, opens = devkey.Store{Dir: t.TempDir()}, errors.New("no H.264 on this PC")
	worker(func(open open, said said) { open("it does not open: the other one", media.VP8) })
	opens = nil
	worker(func(open open, said said) { open("that is not a failure", media.H264) })
}
