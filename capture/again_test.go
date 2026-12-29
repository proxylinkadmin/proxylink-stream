// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"testing"
	"time"
)

// While the screen changes one picture in againEvery is whole; when it rests, the last one once more, once.
func TestWhenTheWholePictureIsFetchedAgain(t *testing.T) {
	at := time.Unix(1000, 0)
	var a again
	if !a.due(at) || a.rest(at) {
		t.Fatal("the first picture is whole, and nothing is owed before it")
	}
	a.gotWhole(at)
	wholes := 0
	for i := 0; i < 150; i++ { // ten seconds of changes
		at = at.Add(time.Second / 15)
		if a.rest(at) {
			t.Fatal("a rest in the middle of changes")
		}
		if a.due(at) {
			wholes++
			a.gotWhole(at)
		} else {
			a.gotPart(at)
		}
	}
	if wholes != 3 {
		t.Fatalf("%d whole pictures in ten seconds of changes", wholes)
	}
	last, rests := at, 0
	for i := 0; i < 100; i++ {
		at = at.Add(33 * time.Millisecond)
		if a.rest(at) {
			if rests++; at.Sub(last) < againRest || at.Sub(last) > againRest+40*time.Millisecond {
				t.Fatalf("after %s", at.Sub(last))
			}
			a.gotWhole(at)
		}
	}
	if rests != 1 {
		t.Fatalf("%d times at one rest", rests)
	}
	// the last change was fetched whole: nothing is owed
	at = at.Add(time.Minute)
	if !a.due(at) {
		t.Fatal("the first change after a long rest is not whole")
	}
	a.gotWhole(at)
	if a.rest(at.Add(time.Minute)) {
		t.Fatal("whole already")
	}
}
