// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

// The notice of a Remote Support session (package supportsvc) is the same bar with one thing more: the
// button "End session". It is there open and folded, so the person never has to look for it. Pressing
// it ends the notice's process with ExitEnd, which the service waits for; that is the whole channel.
// The notice of a managed PC has no button.
//
// It stands bottom LEFT, on every PC. A managed PC's notice stands bottom right and comes to the front again
// and again, so in one corner it would cover End session. Never "left only where our managed service is": the
// corner is in the technician's picture and would tell another company what this PC has.
//
// What this cannot do: whoever has SYSTEM on the PC can hide or end any window. Without the bar the person
// still has End session in the support tool's own window, and closing that window.

import "time"

const (
	// ExitEnd: the person pressed End session. Any other exit of the notice only means it is gone.
	ExitEnd = 20
	// SupportUnfoldFor: the sentence is longer than a managed PC's and the person may see it for the
	// first time in their life.
	SupportUnfoldFor = 10 * time.Second

	ButtonHeightDIP = 26
	ButtonPadDIP    = 12 // inside the button, left and right
	ButtonEdgeDIP   = 3  // around the button in the folded mark
)

// EndLabel: the words on the button.
func EndLabel(lang string) string {
	if lang == "el" {
		return "Τέλος συνεδρίας"
	}
	return "End session"
}

// ButtonAt: where the button of width bw stands in a notice of w x h (its own coordinates): the bottom
// left corner of the open bar, the left end of the folded mark, which is the end that is furthest from a managed
// PC's notice. Never outside the notice.
func ButtonAt(open bool, w, h, bw, dpi int32) Rect {
	r := Rect{B: h - Scale(PanelPadDIP, dpi), L: Scale(PanelPadDIP, dpi)}
	r.T = r.B - Scale(ButtonHeightDIP, dpi)
	if !open {
		e := Scale(ButtonEdgeDIP, dpi)
		r = Rect{T: e, B: h - e, L: e}
	}
	r.R = min(r.L+bw, w)
	r.T = max(r.T, 0)
	return r
}

func (r Rect) Has(x, y int32) bool { return x >= r.L && x < r.R && y >= r.T && y < r.B }

const (
	// SideBySideDIP: from this width of the work area on, both open notices fit next to each other: two times
	// PanelWidthDIP and three margins. On a narrower one the support notice stands at the top.
	SideBySideDIP = 2*PanelWidthDIP + 3*MarginDIP
	// minSupportDIP: the open support notice is never narrower, as long as the screen has the room.
	minSupportDIP = 240
	// CoveredFor: so long something else may lie over End session before the notice moves out from under it.
	CoveredFor = 3 * time.Second
)

// SupportHint: the second line of the open support notice. It names no corner, so it is right in both.
func SupportHint(lang string) string {
	if lang == "el" {
		return "Θα κλείσει σε λίγο σε ένα μικρό σήμα σε αυτή τη γωνία. Πατήστε το για να το δείτε ξανά."
	}
	return Hint(lang)
}

// SupportWidth: how wide the open support notice is: what a managed PC's notice leaves free beside it.
func SupportWidth(work Rect, dpi int32) int32 {
	w := work.W() - Scale(PanelWidthDIP, dpi) - 3*Scale(MarginDIP, dpi)
	w = min(max(w, Scale(minSupportDIP, dpi)), Scale(PanelWidthDIP, dpi))
	return min(w, work.W()-2*Scale(MarginDIP, dpi))
}

// PlaceSupport: bottom left, or top left where the work area is too narrow for two notices. It is Place seen
// in a mirror, with the same care for the taskbar. moved: one height further from the edge, see Cover.
func PlaceSupport(mon, work, tb Rect, edge int, w, h, dpi int32, moved bool) Rect {
	if work.Empty() {
		work = mon
	}
	top := work.W() < Scale(SideBySideDIP, dpi)
	mirror := func(r Rect) Rect {
		if r.Empty() {
			return r
		}
		r.L, r.R = mon.L+mon.R-r.R, mon.L+mon.R-r.L
		if top {
			r.T, r.B = mon.T+mon.B-r.B, mon.T+mon.B-r.T
		}
		return r
	}
	switch {
	case edge == EdgeLeft:
		edge = EdgeRight
	case edge == EdgeRight:
		edge = EdgeLeft
	case top && edge == EdgeTop:
		edge = EdgeBottom
	case top && edge == EdgeBottom:
		edge = EdgeTop
	}
	margin := Scale(MarginDIP, dpi)
	r := Place(mon, mirror(work), mirror(tb), edge, w, h, margin)
	if up := r.H() + margin; moved && r.T-up >= mon.T {
		r.T, r.B = r.T-up, r.B-up
	}
	return mirror(r)
}

// Cover: is something else over End session? Then the notice comes to the front at once, and after CoveredFor
// it moves by its own height, and back again if it is covered there too. It never ends anything: the Start
// menu and Windows' own questions cover it as well.
type Cover struct {
	since time.Time // covered since; zero = free
	Moved bool
}

// Look: one look, on every tick. true: come to the front now.
func (c *Cover) Look(now time.Time, covered bool) bool {
	switch {
	case !covered:
		c.since = time.Time{}
	case c.since.IsZero():
		c.since = now
	case now.Sub(c.since) >= CoveredFor:
		c.Moved, c.since = !c.Moved, now
	}
	return covered
}
