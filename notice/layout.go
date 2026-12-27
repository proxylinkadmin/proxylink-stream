// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

// The pure half of the notice (built and tested everywhere): where it stands,
// how big it is at a DPI, and when it is unfolded. Bottom right, folded
// after 4 s, a click shows it again. Folded it is still a small opaque mark that says a
// session is open and who; it unfolds by itself on a change (the service
// starts a new notice process, which begins unfolded); it never covers the
// taskbar (its clock and notification area): it stands inside the WORK AREA
// of the primary monitor and, where the taskbar still overlaps that (auto
// hide), beside it.

import "time"

// UnfoldFor: how long the whole sentence stays open, at start and after a
// click on the mark.
const UnfoldFor = 4 * time.Second

// Sizes in device independent pixels (96 DPI); Scale turns them into the
// monitor's pixels.
const (
	MarginDIP      = 12  // from the work area's edge
	MarkHeightDIP  = 30  // the folded mark
	MarkPadDIP     = 10  // inside the mark, left and right
	MarkIconDIP    = 14  // the eye
	PanelWidthDIP  = 400 // the unfolded sentence, at most
	PanelPadDIP    = 12
	MinPanelWidDIP = 160
)

type Rect struct{ L, T, R, B int32 }

func (r Rect) W() int32 { return r.R - r.L }
func (r Rect) H() int32 { return r.B - r.T }

func (r Rect) Empty() bool { return r.R <= r.L || r.B <= r.T }

func (r Rect) Intersects(o Rect) bool {
	return !r.Empty() && !o.Empty() && r.L < o.R && o.L < r.R && r.T < o.B && o.T < r.B
}

// Scale: dip at 96 DPI to pixels at dpi, rounded; dpi <= 0 counts as 96.
func Scale(dip, dpi int32) int32 {
	if dpi <= 0 {
		dpi = 96
	}
	return (dip*dpi + 48) / 96
}

// Edge of the taskbar, as ABM_GETTASKBARPOS says it (ABE_*).
const (
	EdgeLeft   = 0
	EdgeTop    = 1
	EdgeRight  = 2
	EdgeBottom = 3
	EdgeNone   = -1 // not known, or not on this monitor
)

// Place: a w x h box in the bottom right corner of the work area, margin
// away from its edges. Where the taskbar (tb, on edge) still overlaps that
// box (an auto-hidden taskbar is not taken out of the work area), the box
// moves off it: above a bottom taskbar, left of a right one, below a top
// one, right of a left one. Always inside the monitor; a box bigger than the
// space is cut to it (it never runs off the screen).
func Place(mon, work Rect, tb Rect, edge int, w, h, margin int32) Rect {
	if work.Empty() {
		work = mon
	}
	if w > work.W()-2*margin {
		w = work.W() - 2*margin
	}
	if h > work.H()-2*margin {
		h = work.H() - 2*margin
	}
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}
	r := Rect{work.R - margin - w, work.B - margin - h, work.R - margin, work.B - margin}
	if edge != EdgeNone && tb.Intersects(mon) && tb.Intersects(r) {
		switch edge {
		case EdgeBottom:
			r.B = tb.T - margin
			r.T = r.B - h
		case EdgeRight:
			r.R = tb.L - margin
			r.L = r.R - w
		case EdgeTop:
			r.T = tb.B + margin
			r.B = r.T + h
		case EdgeLeft:
			r.L = tb.R + margin
			r.R = r.L + w
		}
	}
	// inside the monitor whatever happened above
	if r.L < mon.L {
		r.R += mon.L - r.L
		r.L = mon.L
	}
	if r.T < mon.T {
		r.B += mon.T - r.T
		r.T = mon.T
	}
	if r.R > mon.R {
		r.R = mon.R
	}
	if r.B > mon.B {
		r.B = mon.B
	}
	return r
}

// Fold: is the sentence open? Open at start and for UnfoldFor after each
// Unfold; folded otherwise. Nothing the technician does reaches it: the
// notice has no channel, and a click (the PC's mouse, which the technician
// may hold) can only OPEN it.
type Fold struct {
	For   time.Duration // 0 = UnfoldFor
	until time.Time
}

func (f *Fold) opensFor() time.Duration {
	if f.For > 0 {
		return f.For
	}
	return UnfoldFor
}

// Start: a new notice begins open (a new technician, new rights, something
// that arrived: the service starts a new process for each).
func (f *Fold) Start(now time.Time) { f.until = now.Add(f.opensFor()) }

// Unfold: a click on the notice, folded or open: open for its time from now.
func (f *Fold) Unfold(now time.Time) { f.until = now.Add(f.opensFor()) }

func (f *Fold) Open(now time.Time) bool { return now.Before(f.until) }

// Hint: the second line of the open notice, in the notice's own language.
func Hint(lang string) string {
	if lang == "el" {
		return "Θα κλείσει σε λίγο σε ένα μικρό σήμα κάτω δεξιά. Πατήστε το για να το δείτε ξανά."
	}
	return "It folds into a small mark in this corner. Click the mark to read this again."
}
