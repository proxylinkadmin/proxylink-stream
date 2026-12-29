// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "time"

// The whole picture again, on a PC with a graphics chip.
//
// There the picture is read from a copy of our own in which only the changed rectangles are brought up to date.
// If Windows ever leaves one out, that place of the copy stays wrong until it changes again, and nothing that is
// made from the copy can show it. So the whole picture is fetched once when the screen has come to rest, and
// every few seconds while it changes; package screen compares it with what it has.
//
// Without a chip the picture is Windows' own memory and always whole: none of this is needed.

const (
	// againEvery: while the screen changes, this long after the last whole picture the next one is whole.
	againEvery = 3 * time.Second
	// againRest: nothing new for this long is a rest.
	againRest = 300 * time.Millisecond
)

// again says when the whole picture is due. The zero value: no picture yet.
type again struct {
	whole time.Time // when the whole picture was fetched last
	part  time.Time // when a part was fetched last
	owed  bool      // parts were fetched since the whole picture
}

// due: the picture that just came is fetched whole.
func (a *again) due(now time.Time) bool { return now.Sub(a.whole) >= againEvery }

// rest: nothing came; the last picture is fetched again, whole, once.
func (a *again) rest(now time.Time) bool { return a.owed && now.Sub(a.part) >= againRest }

func (a *again) gotWhole(now time.Time) { a.whole, a.owed = now, false }
func (a *again) gotPart(now time.Time)  { a.part, a.owed = now, true }
