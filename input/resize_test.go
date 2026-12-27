// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"testing"
)

// A screen size change: the generation moves on, a click aimed at the old picture is refused as
// stale, held buttons are let go with one note, held keys stay held, and clicks map with the new size.
func TestResizeMovesTheGenerationAndLetsGoOfButtonsOnly(t *testing.T) {
	w := newWorld(t, RightInput)
	g0 := w.app.Gen()
	if _, p := w.send(key("ShiftLeft", true)); p != Applied {
		t.Fatalf("shift: %s", p)
	}
	if _, p := w.send(Event{Kind: KindButton, Gen: g0, X: 100, Y: 100, Button: BtnLeft, Down: true}); p != Applied {
		t.Fatalf("button: %s", p)
	}
	if w.app.Resize(1920, 1080) {
		t.Fatal("the same size is not a resize")
	}
	if !w.app.Resize(1280, 720) {
		t.Fatal("a new size was not taken")
	}
	if w.app.Gen() == g0 {
		t.Fatal("the generation did not move on")
	}
	if w.app.Held() != 1 {
		t.Fatalf("held %d, want the key only", w.app.Held())
	}
	n := w.app.TakeNotes()
	if len(n) != 1 || n[0].Ch != AckPCRelease || byte(n[0].Result) != ReasonScreenSize || ReasonWord(ReasonScreenSize) != "screen_size" {
		t.Fatalf("notes %+v", n)
	}
	last := w.inj.calls[len(w.inj.calls)-1]
	if last != "button 1 false" {
		t.Fatalf("last call %q", last)
	}
	// the old generation: stale, nothing injected
	before := len(w.inj.calls)
	if _, p := w.send(Event{Kind: KindMove, Gen: g0, X: 10, Y: 10}); p != StaleGen || len(w.inj.calls) != before {
		t.Fatalf("old generation: %s", p)
	}
	// the new size: a pixel past 1280 is outside the picture now
	if _, p := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 1500, Y: 10}); p != OutOfPicture {
		t.Fatalf("x 1500 at 1280 wide: %s", p)
	}
	if _, p := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 1279, Y: 719}); p != Applied {
		t.Fatalf("x 1279 at 1280 wide: %s", p)
	}
	// nothing held: a resize writes no note
	w.app.TakeNotes()
	if !w.app.Resize(1920, 1080) || len(w.app.TakeNotes()) != 0 {
		t.Fatal("a resize with no button held wrote a note")
	}
}

// After Stop nothing is injected, a resize included.
func TestResizeAfterStopInjectsNothing(t *testing.T) {
	w := newWorld(t, RightInput)
	w.send(Event{Kind: KindButton, Gen: w.app.Gen(), X: 1, Y: 1, Button: BtnLeft, Down: true})
	w.app.Stop()
	before := len(w.inj.calls)
	w.app.Resize(800, 600)
	if len(w.inj.calls) != before {
		t.Fatal("a resize after Stop injected")
	}
}
