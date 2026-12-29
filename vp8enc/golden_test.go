// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Without SetMotion the encoder gives the very bytes it gave before the vector existed.
func TestWithoutMotionNothingChanged(t *testing.T) {
	const want = "1adfd682164578d0dc5d6e214d9d409bc4b460f3d16d77ff7e62fe5947da7f2e"
	h := sha256.New()
	for _, sz := range [][2]int{{640, 360}, {1918, 1078}, {34, 18}} {
		s := newScene(sz[0], sz[1], 8)
		e := mustNew(t, media.EncoderConfig{W: sz[0], H: sz[1], FPS: 30, BitrateBps: 1_200_000, RefreshPeriod: 9, KeyMaxBytes: 40_000})
		for n := 0; n < 40; n++ {
			if n == 17 {
				e.RequestKeyFrame()
			}
			ef, err := e.Encode(s.frame(n, []int{1, 3, 0, 2, 4}[n/8]))
			if err != nil {
				t.Fatal(err)
			}
			if ef != nil {
				h.Write(ef.Data)
			}
			h.Write([]byte{'|'})
		}
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
		t.Fatalf("other bytes: %s", got)
	}
}
