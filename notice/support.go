// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

// The notice of a Remote Support session (package supportsvc) is the same bar with one thing more: the
// button "End session". It is there open and folded, so the person never has to look for it. Pressing
// it ends the notice's process with ExitEnd, which the service waits for; that is the whole channel.
// The notice of a managed PC has no button.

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
// right corner of the open bar, the right end of the folded mark. Never outside the notice.
func ButtonAt(open bool, w, h, bw, dpi int32) Rect {
	r := Rect{B: h - Scale(PanelPadDIP, dpi), R: w - Scale(PanelPadDIP, dpi)}
	r.T = r.B - Scale(ButtonHeightDIP, dpi)
	if !open {
		e := Scale(ButtonEdgeDIP, dpi)
		r = Rect{T: e, B: h - e, R: w - e}
	}
	r.L = max(r.R-bw, 0)
	r.T = max(r.T, 0)
	return r
}

func (r Rect) Has(x, y int32) bool { return x >= r.L && x < r.R && y >= r.T && y < r.B }

// Press: a press is the button going down AND up on it.
type Press struct{ down bool }

func (p *Press) Down(on bool) { p.down = on }

func (p *Press) Up(on bool) (pressed bool) {
	pressed = p.down && on
	p.down = false
	return pressed
}
