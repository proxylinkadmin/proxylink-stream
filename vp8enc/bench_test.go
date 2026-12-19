// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"fmt"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// stripFrames: the static scene with only a 504x32 clock strip changing.
func stripFrames(s *scene, n int) []*media.Frame {
	out := make([]*media.Frame, n)
	for i := range out {
		f := cloneFrame(s.base)
		for y := 0; y < 32; y++ {
			for x := 0; x < 504; x++ {
				v := byte(16)
				if ((x/12)*7+i*(1+(x/12)%5))%2 == 0 {
					v = 235
				}
				f.Y[y*f.StrideY+x] = v
			}
		}
		out[i] = f
	}
	return out
}

func benchEncode(b *testing.B, workers int, frames []*media.Frame, bitrate, warm int) {
	e, err := New(media.EncoderConfig{W: 1920, H: 1080, FPS: 30, BitrateBps: bitrate, KeyMaxBytes: 60_000})
	if err != nil {
		b.Fatal(err)
	}
	e.SetWorkers(workers)
	for i := 0; i < warm; i++ { // key frame and refinement are not what is measured
		if _, err := e.Encode(frames[i%len(frames)]); err != nil {
			b.Fatal(err)
		}
	}
	var bytes, coded int
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ef, err := e.Encode(frames[(warm+i)%len(frames)])
		if err != nil {
			b.Fatal(err)
		}
		if ef != nil {
			bytes += len(ef.Data)
			coded++
		}
	}
	b.StopTimer()
	if coded > 0 {
		b.ReportMetric(float64(bytes)/float64(b.N), "bytes/frame")
	}
	b.ReportMetric(float64(coded)/float64(b.N), "coded/frame")
	if coded > 0 {
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(coded)/1e6, "ms/coded-frame")
	}
	b.ReportMetric(float64(e.LastQ()), "lastQ")
	perFrame := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
	b.ReportMetric(perFrame*30/1e9, "wall-s-per-30fps-s")
}

func Benchmark1080p(b *testing.B) {
	s := newScene(1920, 1080, 1)
	static := []*media.Frame{s.frame(0, 0)}
	strip := stripFrames(s, 16)
	motion := make([]*media.Frame, 8)
	for i := range motion {
		motion[i] = s.frame(i, 2)
	}
	smooth := make([]*media.Frame, 16)
	for i := range smooth {
		smooth[i] = s.frame(i, 4)
	}
	scroll := make([]*media.Frame, 16)
	for i := range scroll {
		scroll[i] = s.frame(i, 3)
	}
	for _, workers := range []int{1, 2, 4} {
		b.Run(fmt.Sprintf("FullChangeSmooth4Mbit/workers=%d", workers), func(b *testing.B) { benchEncode(b, workers, smooth, 4_000_000, 20) })
		b.Run(fmt.Sprintf("ScrollingPage4Mbit/workers=%d", workers), func(b *testing.B) { benchEncode(b, workers, scroll, 4_000_000, 20) })
		// 400 warm-up frames: the static picture has been refined and is quiet.
		b.Run(fmt.Sprintf("Static/workers=%d", workers), func(b *testing.B) { benchEncode(b, workers, static, 2_500_000, 400) })
		b.Run(fmt.Sprintf("StripOnly/workers=%d", workers), func(b *testing.B) { benchEncode(b, workers, strip, 2_500_000, 400) })
		b.Run(fmt.Sprintf("FullChangeNoise4Mbit/workers=%d", workers), func(b *testing.B) { benchEncode(b, workers, motion, 4_000_000, 20) })
	}
	b.Run("KeyFrame/workers=1", func(b *testing.B) {
		e, _ := New(media.EncoderConfig{W: 1920, H: 1080, FPS: 30, BitrateBps: 2_500_000, KeyMaxBytes: 60_000})
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			e.RequestKeyFrame()
			if _, err := e.Encode(motion[i%len(motion)]); err != nil {
				b.Fatal(err)
			}
		}
	})
}
