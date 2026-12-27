// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// ---- the ids ---------------------------------------------------------------------------------

func f(name string, x int32) Found { return Found{Name: name, X: x, Y: 0, W: 1920, H: 1080} }

func TestAScreenThatComesBackHasItsIdAgain(t *testing.T) {
	var tb Table
	a := tb.Build([]Found{f("A", 0), f("B", 1920)})
	if len(a) != 2 || a[0].ID != 1 || !a[0].Main || a[1].ID != 2 || a[1].Main {
		t.Fatalf("%+v", a)
	}
	b := tb.Build([]Found{f("A", 0)})
	if len(b) != 1 || b[0].ID != 1 {
		t.Fatalf("%+v", b)
	}
	c := tb.Build([]Found{f("C", 1920), f("A", 0), f("B", 3840)})
	if c[0].ID != 3 || c[1].ID != 1 || !c[1].Main || c[2].ID != 2 {
		t.Fatalf("%+v", c)
	}
}

// The seventeenth name takes the id of the screen that has been away longest; a screen listed now
// never loses its id.
func TestTheSeventeenthNameTakesTheOldestAbsentId(t *testing.T) {
	var tb Table
	for i := 0; i < 16; i++ {
		tb.Build([]Found{f("main", 0), f(string(rune('a'+i)), 1920)})
	}
	// "main" has id 1 and a..o have 2..16; "p" came when all sixteen were given and took the id of
	// the screen away longest ("a"). Another new name does the same.
	got := tb.Build([]Found{f("main", 0), f("new", 1920)})
	if len(got) != 2 || got[0].ID != 1 {
		t.Fatalf("%+v", got)
	}
	if got[1].ID < 2 || got[1].ID > 16 {
		t.Fatalf("the new screen has id %d", got[1].ID)
	}
	again := tb.Build([]Found{f("main", 0), f("new", 1920)})
	if again[1].ID != got[1].ID {
		t.Fatalf("the id moved: %d then %d", got[1].ID, again[1].ID)
	}
}

func TestMoreThanSixteenAtOnce(t *testing.T) {
	var tb Table
	var found []Found
	for i := 0; i < 20; i++ {
		found = append(found, f(string(rune('a'+i)), int32(i)*1920))
	}
	found[19].X = 32000 // still a place that can be sent
	got := tb.Build(found)
	if len(got) != screens.MaxOutputs {
		t.Fatalf("%d listed", len(got))
	}
	if screens.Check(screens.List{Shown: got[0].ID, Outputs: Outputs(got)}) != nil {
		t.Fatal("the list of a PC with twenty screens does not pass its own check")
	}
}

// Duplicate mode: two names, one rectangle, one entry. Asking for it shows the first; the second
// name still stands for the same entry.
func TestScreensThatShowTheSameAreOne(t *testing.T) {
	var tb Table
	got := tb.Build([]Found{f("A", 0), f("B", 0), f("C", 1920)})
	if len(got) != 2 || !got[0].Holds("A") || !got[0].Holds("B") || got[0].Holds("C") || got[1].ID != 2 {
		t.Fatalf("%+v", got)
	}
	if screens.Check(screens.List{Shown: 1, Outputs: Outputs(got)}) != nil {
		t.Fatal("a PC in duplicate mode has no list")
	}
}

func TestWhatCannotBeListedIsLeftOut(t *testing.T) {
	var tb Table
	got := tb.Build([]Found{
		f("A", 0),
		{Name: "overlaps", X: 100, Y: 100, W: 1920, H: 1080},
		{Name: "", X: 5000, W: 100, H: 100},
		{Name: "huge", X: 5000, W: 20000, H: 100},
		{Name: "far", X: 40000, W: 100, H: 100},
		{Name: "turned", X: -1080, W: 1080, H: 1920, Rotated: true},
	})
	if len(got) != 2 || got[0].Names[0] != "A" || got[1].Names[0] != "turned" || !got[1].Cannot {
		t.Fatalf("%+v", got)
	}
	if tb.Build(nil) != nil {
		t.Fatal("a list of nothing")
	}
}

// The start of every session, and what the capture did before it could choose: the screen at
// (0,0), else the first one listed.
func TestPickWithNoWishIsTheOldRule(t *testing.T) {
	var tb Table
	l := tb.Build([]Found{f("left", -1920), f("origin", 0), f("right", 1920)})
	if n, lost, ok := Pick(l, 0); !ok || lost || n.Names[0] != "origin" {
		t.Fatalf("%+v", n)
	}
	var tb2 Table
	l = tb2.Build([]Found{f("first", 100), f("second", 3000)})
	if n, lost, ok := Pick(l, 0); !ok || lost || n.Names[0] != "first" || !n.Main {
		t.Fatalf("%+v", n)
	}
	if _, _, ok := Pick(nil, 0); ok {
		t.Fatal("picked from nothing")
	}
}

func TestPickAWish(t *testing.T) {
	var tb Table
	l := tb.Build([]Found{f("A", 0), f("B", 1920), {Name: "T", X: -1080, W: 1080, H: 1920, Rotated: true}})
	if n, lost, _ := Pick(l, 2); lost || n.Names[0] != "B" {
		t.Fatalf("%+v", n)
	}
	if n, lost, _ := Pick(l, 3); !lost || n.Names[0] != "A" {
		t.Fatalf("a turned screen: %+v lost %v", n, lost)
	}
	if n, lost, _ := Pick(l, 9); !lost || n.Names[0] != "A" {
		t.Fatalf("an id that is not listed: %+v lost %v", n, lost)
	}
}
