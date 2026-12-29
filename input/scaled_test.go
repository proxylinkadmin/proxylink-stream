// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"testing"
	"time"
)

func TestAPixelOfASmallerPictureIsItsPlaceOnTheScreen(t *testing.T) {
	for _, c := range [][2]int{{1368, 2736}, {912, 1824}, {1280, 1920}, {720, 1080}, {682, 1366}, {1024, 1367}, {8192, 16384}} {
		n, full := c[0], c[1]
		if a, b := FromScaled(0, n, full), FromScaled(uint16(n-1), n, full); a != 0 || int(b) != full-1 {
			t.Fatalf("%v: the edges are %d and %d", c, a, b)
		}
		for x := 0; x < n; x++ {
			got, centre := float64(FromScaled(uint16(x), n, full)), (float64(x)+.5)*float64(full)/float64(n)-.5
			if d := got - centre; d > 1.01 || d < -1.01 {
				t.Fatalf("%v: pixel %d is %v, its centre %v", c, x, got, centre)
			}
		}
	}
	for x := uint16(0); x < 300; x++ { // not made smaller: itself, whatever comes in
		if FromScaled(x, 200, 200) != x || FromScaled(x, 200, 0) != x || FromScaled(x, 1, 1) != x {
			t.Fatalf("%d moved", x)
		}
	}
}

// The picture is half of the screen: every click lands where it was aimed, on the main screen and on another
// one, and a screen of another size with the same picture size moves the generation.
func TestClicksOnASmallerPicture(t *testing.T) {
	w := newScreenWorld(t)
	w.app = NewApplier(w.sess, w.key, RightInput, 960, 540, w.m, func() time.Time { return w.exp })
	w.app.Full(1920, 1080)
	at := func(x, y uint16, wx, wy int32) {
		t.Helper()
		if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: x, Y: y}); r != Applied {
			t.Fatalf("%d,%d: %s", x, y, r)
		}
		if gx, gy := w.at(t); gx != wx || gy != wy {
			t.Fatalf("%d,%d landed at %d,%d, want %d,%d", x, y, gx, gy, wx, wy)
		}
	}
	at(0, 0, 0, 0)
	at(959, 539, 1919, 1079)
	at(480, 270, 961, 541)
	if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 960, Y: 10}); r != OutOfPicture {
		t.Fatalf("a pixel beside the picture: %s", r)
	}

	w.app.SetScreenOf(rightScreen, 960, 540, 1920, 1080, time.Now())
	at(0, 0, 1920, 0)
	at(959, 539, 3839, 1079)

	g := w.app.Gen()
	if w.app.ResizeOf(960, 540, 1920, 1080) || w.app.Gen() != g {
		t.Fatal("nothing changed and it was taken for a resize")
	}
	if !w.app.ResizeOf(960, 540, 1440, 810) || w.app.Gen() == g {
		t.Fatal("another screen size with the same picture size was not taken")
	}
	at(959, 539, 1920+1439, 809)

	// the next screen fits as it is: one to one again
	w.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	at(959, 539, 1920+959, 539)
}
