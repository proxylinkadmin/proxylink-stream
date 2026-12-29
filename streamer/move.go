// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"runtime"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/cputime"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// How many pictures a second while the screen changes.
//
// Every new picture costs the PC processor time, and how much differs a hundredfold between PCs: on a VM with two
// processors 15 pictures of a scroll are a fifth of the machine, on a strong PC 30 of a film are not noticed. So
// an encoder that costs processor time for each picture (byCost) gets as many as the PC can afford, measured on
// what this very process uses for a picture on this screen, now.

const (
	// moveShare: while the screen changes our process may take this much of all the PC's processors...
	moveShare = 0.20
	// moveFilm: ...a film this much. Fewer pictures are seen at once in a film, and it is watched, not worked with.
	moveFilm = 0.25
	// moveLeast: ...but fewer pictures than this look broken, whatever they cost.
	moveLeast = 12
	// encoderNothing: an encoder that took so many pictures and never gave one is broken (Config.EncoderUsed).
	encoderNothing = 30
	// moveFirst: until it was measured.
	moveFirst = 15
	// A measurement: at least so long and so many new pictures, without a rest in between.
	moveOver  = time.Second
	moveCount = 5
	moveRest  = 500 * time.Millisecond
)

// encoderProved: an encoder that has given pictures for so long works on this PC (Config.EncoderUsed). A variable
// for the tests.
var encoderProved = time.Minute

// byCost: an encoder that wants its pictures limited to what the PC can afford.
type byCost interface{ Paced() bool }

// afford measures what a new picture costs. The zero value measures with the real clock of this process.
type afford struct {
	most  float64 // the loop's own pace
	procs int
	used  func() time.Duration

	cost time.Duration // of processor time for one new picture, 0 = not measured yet
	from time.Time     // the measurement that runs: since when, what was used then, the pictures since
	at0  time.Duration
	n    int
	last time.Time

	// shares: for each measurement what this process took of all the PC's processors, and of what came faster
	// than moveFirst new pictures a second only so much as that many cost: a strong PC may show more.
	shares []float64
}

// sharesMost: so many measurements are kept; an hour of a moving screen.
const sharesMost = 3600

func newAfford(fps int) *afford {
	return &afford{most: float64(fps), procs: runtime.NumCPU(), used: cputime.Used}
}

// picture: a new picture went through the encoder just now. true: there is a new measurement.
func (a *afford) picture(now time.Time) bool {
	rested := now.Sub(a.last) > moveRest
	a.last = now
	if a.from.IsZero() || rested {
		a.from, a.at0, a.n = now, a.used(), 0
		return false
	}
	if a.n++; a.n < moveCount || now.Sub(a.from) < moveOver {
		return false
	}
	u := a.used()
	c := (u - a.at0) / time.Duration(a.n)
	over := max(now.Sub(a.from).Seconds(), float64(a.n)/moveFirst)
	n := a.n
	a.from, a.at0, a.n = now, u, 0
	if c <= 0 {
		return false // the system did not say
	}
	if len(a.shares) < sharesMost {
		a.shares = append(a.shares, c.Seconds()*float64(n)/over/float64(a.procs))
	}
	if a.cost > 0 {
		c = (a.cost + c) / 2
	}
	a.cost = c
	return true
}

// fps: so many new pictures a second the PC can afford, when they may take share of its processors.
func (a *afford) fps(share float64) float64 {
	if a.cost <= 0 {
		return min(moveFirst, a.most)
	}
	return min(max(share*float64(a.procs)/a.cost.Seconds(), moveLeast), a.most)
}

func shareOf(enc media.Encoder) float64 {
	if playing(enc) {
		return moveFilm
	}
	return moveShare
}

// moveFPS: the limit while the screen changes, 0 = none. set is Config.MoveFPS: above 0 it is the limit for every
// encoder, below 0 there is none, and 0 leaves it to the encoder and the PC.
func moveFPS(set int, enc media.Encoder, a *afford) float64 {
	if set != 0 {
		return float64(max(0, set))
	}
	if e, ok := enc.(byCost); ok && e.Paced() {
		return a.fps(shareOf(enc))
	}
	return 0
}

// waitFor: how long one turn of the loop waits for the screen to change. While a film plays the next picture is on
// its way: giving up after half a turn sent the last one again and lost a whole turn, a quarter of the film's
// pictures (measured on a VM: 11 new ones a second instead of 15).
func waitFor(enc media.Encoder, turn, since time.Duration) time.Duration {
	if playing(enc) && since < filmGap {
		return 3 * turn / 2
	}
	return turn / 2
}

func playing(enc media.Encoder) bool {
	e, ok := enc.(interface{ Playing() bool })
	return ok && e.Playing()
}

// filmGap: nothing changed for so long, and the film has stopped or stands: the pace is the old one again.
const filmGap = 200 * time.Millisecond

// moveLimit holds the pictures to a number a second that need not divide the loop's pace: each one moves the time
// of the next on by its share, so 12 a second are now two turns and now three. After a rest nothing waits.
type moveLimit struct{ due time.Time }

// soon: the next new picture waits. turn is the loop's own pace: the turn nearest to the time is taken.
func (m *moveLimit) soon(fps float64, turn time.Duration, now time.Time) bool {
	return fps > 0 && now.Before(m.due.Add(-turn/2))
}

// took: a new picture was fetched.
func (m *moveLimit) took(fps float64, now time.Time) {
	if fps <= 0 {
		m.due = time.Time{}
		return
	}
	every := time.Duration(float64(time.Second) / fps)
	if now.Sub(m.due) >= every {
		m.due = now
	}
	m.due = m.due.Add(every)
}
