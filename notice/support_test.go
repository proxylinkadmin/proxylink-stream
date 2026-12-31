// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The button is inside the notice, open and folded, at every scale, also when the notice was cut.
func TestEndButtonIsInsideTheNotice(t *testing.T) {
	for _, dpi := range []int32{96, 120, 144, 192, 288} {
		for _, open := range []bool{true, false} {
			for _, size := range [][2]int32{{Scale(PanelWidthDIP, dpi), Scale(140, dpi)}, {Scale(260, dpi), Scale(MarkHeightDIP, dpi)}, {Scale(60, dpi), Scale(30, dpi)}} {
				r := ButtonAt(open, size[0], size[1], Scale(110, dpi), dpi)
				if r.L < 0 || r.T < 0 || r.R > size[0] || r.B > size[1] || r.W() < Scale(20, dpi) || r.H() < Scale(15, dpi) {
					t.Errorf("dpi %d open %v in %v: %+v", dpi, open, size, r)
				}
			}
		}
	}
}

func TestTheEdgesOfTheButton(t *testing.T) {
	b := Rect{10, 10, 20, 20}
	if !b.Has(10, 19) || b.Has(20, 15) || b.Has(15, 9) {
		t.Error("the edges")
	}
}

func TestSupportNoticeStaysOpenLonger(t *testing.T) {
	now := time.Unix(100, 0)
	f := Fold{For: SupportUnfoldFor}
	f.Start(now)
	if !f.Open(now.Add(9*time.Second)) || f.Open(now.Add(10*time.Second)) {
		t.Error("not ten seconds")
	}
	var managed Fold
	managed.Start(now)
	if !managed.Open(now.Add(3*time.Second)) || managed.Open(now.Add(4*time.Second)) {
		t.Error("a managed PC's notice changed")
	}
	if EndLabel("en") != "End session" || EndLabel("el") != "Τέλος συνεδρίας" {
		t.Error("the words")
	}
}

// Only a support notice has the button, and ExitEnd comes from nowhere but the button going down on it.
func TestOnlyTheButtonEndsTheSession(t *testing.T) {
	b, err := os.ReadFile("notice_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Count(s, "os.Exit(") != 1 || !strings.Contains(s, "if m == wmLButtonDown && on {\n\t\tos.Exit(ExitEnd)") {
		t.Error("the notice ends itself somewhere else")
	}
	if !strings.Contains(s, "func Show(text, mark string) error { return show(text, mark, Language(), nil) }") {
		t.Error("a managed PC's notice has a button")
	}
}

// Beside a managed PC's notice: whatever the screen, its scale and the taskbar, the two never touch, open or
// folded, and ours keeps its whole width and stays on the screen. Moved it is free of its first place.
func TestTheTwoNoticesNeverTouch(t *testing.T) {
	for _, px := range [][2]int32{{800, 600}, {1024, 768}, {1280, 720}, {1366, 768}, {1920, 1080}, {3840, 2160}} {
		for _, dpi := range []int32{96, 120, 144, 192} {
			m := Rect{0, 0, px[0], px[1]}
			if m.W() < Scale(500, dpi) || m.H() < Scale(480, dpi) {
				continue // Windows does not offer it
			}
			bar := Scale(48, dpi)
			for edge, tb := range map[int]Rect{EdgeBottom: {0, m.B - bar, m.R, m.B}, EdgeTop: {0, 0, m.R, bar}, EdgeLeft: {0, 0, bar, m.B}, EdgeRight: {m.R - bar, 0, m.R, m.B}, EdgeNone: {}} {
				for _, hidden := range []bool{false, true} {
					work := m
					if !hidden {
						switch edge {
						case EdgeBottom:
							work.B = tb.T
						case EdgeTop:
							work.T = tb.B
						case EdgeLeft:
							work.L = tb.R
						case EdgeRight:
							work.R = tb.L
						}
					}
					mg := Scale(MarginDIP, dpi)
					theirs := min(Scale(PanelWidthDIP, dpi), work.W()-2*mg)
					for _, s := range [][4]int32{{SupportWidth(work, dpi), Scale(170, dpi), theirs, Scale(110, dpi)},
						{Scale(290, dpi), Scale(MarkHeightDIP, dpi), Scale(170, dpi), Scale(MarkHeightDIP, dpi)}} {
						managed := Place(m, work, tb, edge, s[2], s[3], mg)
						ours := PlaceSupport(m, work, tb, edge, s[0], s[1], dpi, false)
						what := fmt.Sprintf("%v dpi %d taskbar %d hidden %v: ours %v, theirs %v, taskbar %v", px, dpi, edge, hidden, ours, managed, tb)
						// a hidden taskbar on the side takes a little of both when it is shown: then they may meet by that much
						if ours.Intersects(managed) && !(hidden && (edge == EdgeLeft || edge == EdgeRight)) {
							t.Error("they touch: " + what)
						}
						if ours.Intersects(tb) || ours.W() != s[0] || ours.H() != s[1] || ours.L < m.L || ours.T < m.T || ours.R > m.R || ours.B > m.B {
							t.Error("the place: " + what)
						}
						if top := ours.T < m.H()/2; top != (work.W() < Scale(836, dpi)) || ours.L > m.W()/2 {
							t.Error("the corner: " + what)
						}
						if moved := PlaceSupport(m, work, tb, edge, s[0], s[1], dpi, true); moved == ours && ours.H()*2+3*mg < work.H()-bar || moved != ours && moved.Intersects(ours) || moved.T < m.T || moved.B > m.B {
							t.Errorf("moved to %v: %s", moved, what)
						}
						b := ButtonAt(s[1] > Scale(MarkHeightDIP, dpi), s[0], s[1], Scale(120, dpi), dpi)
						if b.L += ours.L; b.L > ours.L+Scale(PanelPadDIP, dpi) {
							t.Error("End session is not at the left end: " + what)
						}
					}
				}
			}
		}
	}
}

func TestACoveredButtonComesToTheFrontAndThenMoves(t *testing.T) {
	t0 := time.Unix(100, 0)
	var c Cover
	if c.Look(t0, false) || c.Moved {
		t.Fatal("a free button does something")
	}
	if !c.Look(t0, true) || c.Moved || !c.Look(t0.Add(CoveredFor-1), true) || c.Moved {
		t.Fatal("covered: to the front at once, and not moved before its time")
	}
	c.Look(t0.Add(CoveredFor-1), false) // it was enough
	if c.Look(t0.Add(CoveredFor), true); c.Moved {
		t.Fatal("the time did not begin again")
	}
	if c.Look(t0.Add(2*CoveredFor), true); !c.Moved {
		t.Fatal("not moved")
	}
	if c.Look(t0.Add(2*CoveredFor+1), false); !c.Moved {
		t.Fatal("it went back under whatever covered it")
	}
	c.Look(t0.Add(3*CoveredFor), true)
	if c.Look(t0.Add(4*CoveredFor), true); c.Moved {
		t.Fatal("covered in the second place too: not moved back")
	}
}

// The corner is no secret-teller: nothing in this package knows whether our managed service is here. And the
// words name no corner, because on a narrow screen it is another one.
func TestTheCornerSaysNothing(t *testing.T) {
	for _, f := range []string{"support.go", "notice_windows.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "OpenSCManager") || strings.Contains(string(b), `"ProxyLinkStream"`) {
			t.Errorf("%s asks for the managed service", f)
		}
	}
	for _, l := range []string{"en", "el"} {
		if h := SupportHint(l); strings.Contains(h, "δεξιά") || strings.Contains(h, "αριστερά") || strings.Contains(h, "right") || strings.Contains(h, "left") {
			t.Error(h)
		}
	}
}
