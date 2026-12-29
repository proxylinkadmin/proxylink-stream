// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// 1920x1080 at 100, 150, 200 %: the physical monitor in pixels.
func mon(scale int32) Rect { return Rect{0, 0, 1920 * scale / 100, 1080 * scale / 100} }

func TestPlaceBottomRightAboveTheTaskbar(t *testing.T) {
	for _, sc := range []int32{100, 125, 150, 175, 200} {
		dpi := 96 * sc / 100
		m := mon(sc)
		tbH := Scale(48, dpi)
		tb := Rect{m.L, m.B - tbH, m.R, m.B}
		work := Rect{m.L, m.T, m.R, tb.T}
		w, h, mg := Scale(150, dpi), Scale(MarkHeightDIP, dpi), Scale(MarginDIP, dpi)
		r := Place(m, work, tb, EdgeBottom, w, h, mg)
		if r.Intersects(tb) {
			t.Errorf("%d%%: %v covers the taskbar %v", sc, r, tb)
		}
		if r.R != work.R-mg || r.B != work.B-mg || r.W() != w || r.H() != h {
			t.Errorf("%d%%: %v, want bottom right of %v with margin %d", sc, r, work, mg)
		}
	}
}

func TestPlaceTaskbarOnEachEdge(t *testing.T) {
	m := mon(150)
	th := int32(72)
	cases := map[int]Rect{
		EdgeLeft:   {m.L, m.T, m.L + th, m.B},
		EdgeRight:  {m.R - th, m.T, m.R, m.B},
		EdgeTop:    {m.L, m.T, m.R, m.T + th},
		EdgeBottom: {m.L, m.B - th, m.R, m.B},
	}
	for edge, tb := range cases {
		work := m
		switch edge {
		case EdgeLeft:
			work.L = tb.R
		case EdgeRight:
			work.R = tb.L
		case EdgeTop:
			work.T = tb.B
		case EdgeBottom:
			work.B = tb.T
		}
		r := Place(m, work, tb, edge, 600, 120, 18)
		if r.Intersects(tb) || r.L < work.L || r.R > work.R || r.T < work.T || r.B > work.B {
			t.Errorf("edge %d: %v vs taskbar %v work %v", edge, r, tb, work)
		}
	}
}

// Auto-hide: the work area IS the monitor, the taskbar pops over it; the
// notice stands beside the taskbar's shown place, never over its clock.
func TestPlaceAutoHiddenTaskbar(t *testing.T) {
	m := mon(100)
	for edge, tb := range map[int]Rect{
		EdgeBottom: {0, 1032, 1920, 1080},
		EdgeRight:  {1872, 0, 1920, 1080},
	} {
		r := Place(m, m, tb, edge, 300, 30, 12)
		if r.Intersects(tb) || r.L < 0 || r.T < 0 {
			t.Errorf("edge %d: %v over the auto-hidden taskbar %v", edge, r, tb)
		}
	}
}

// Two monitors: the taskbar of ANOTHER monitor (or none known) changes nothing.
func TestPlaceOtherMonitorsTaskbarIgnored(t *testing.T) {
	m := mon(100)
	work := Rect{0, 0, 1920, 1032}
	other := Rect{1920, 1032, 3840, 1080}
	a := Place(m, work, other, EdgeBottom, 300, 30, 12)
	b := Place(m, work, Rect{}, EdgeNone, 300, 30, 12)
	if a != b || a.B != 1020 || a.R != 1908 {
		t.Fatalf("%v %v", a, b)
	}
	// a primary to the right of another monitor (negative coordinates elsewhere)
	m2 := Rect{-1920, 0, 0, 1080}
	r := Place(m2, Rect{-1920, 0, 0, 1040}, Rect{-1920, 1040, 0, 1080}, EdgeBottom, 300, 30, 12)
	if r.R != -12 || r.B != 1028 {
		t.Fatalf("%v", r)
	}
}

func TestPlaceNeverOffTheScreen(t *testing.T) {
	m := Rect{0, 0, 800, 600}
	r := Place(m, m, Rect{}, EdgeNone, 2000, 2000, 12)
	if r.L < m.L || r.T < m.T || r.R > m.R || r.B > m.B || r.Empty() {
		t.Fatal(r)
	}
}

func TestScale(t *testing.T) {
	for _, c := range [][3]int32{{30, 96, 30}, {30, 144, 45}, {30, 192, 60}, {12, 120, 15}, {30, 0, 30}} {
		if got := Scale(c[0], c[1]); got != c[2] {
			t.Errorf("Scale(%d,%d)=%d want %d", c[0], c[1], got, c[2])
		}
	}
}

func TestFoldOpensFor4sAndAClickOnlyOpens(t *testing.T) {
	var f Fold
	t0 := time.Unix(1000, 0)
	if f.Open(t0) {
		t.Fatal("open before start")
	}
	f.Start(t0)
	if !f.Open(t0.Add(UnfoldFor-time.Millisecond)) || f.Open(t0.Add(UnfoldFor)) {
		t.Fatal("not open for exactly UnfoldFor")
	}
	f.Unfold(t0.Add(10 * time.Second))
	if !f.Open(t0.Add(13*time.Second)) || f.Open(t0.Add(14*time.Second)) {
		t.Fatal("a click does not open it for UnfoldFor")
	}
	if UnfoldFor != 4*time.Second {
		t.Fatal("the notice unfolds for 4 s")
	}
}

// The notice's window: never see-through, never click-through, no channel,
// nothing that closes, folds or hides it. Read from the source (it only
// builds for Windows).
func TestNoticeWindowRules(t *testing.T) {
	b, err := os.ReadFile("notice_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	create := regexp.MustCompile(`procCreateWindowExW\.Call\(([^,]+),`).FindAllStringSubmatch(src, -1)
	if len(create) != 1 || strings.Contains(create[0][1], "Transparent") || strings.Contains(create[0][1], "Layered") ||
		!strings.Contains(create[0][1], "wsExTopmost") || !strings.Contains(create[0][1], "wsExNoActivate") {
		t.Fatalf("CreateWindowExW styles: %v", create)
	}
	for _, bad := range []string{"0x00000020", "0x00080000", "SetLayeredWindowAttributes", "CreatePipe", "CreateNamedPipe",
		"WSASocket", "net.", "Open" + "Clipboard", "Send" + "Input", "SetWindows" + "HookEx", "RegisterWindowMessage", "ChangeWindowMessageFilter",
		"swHide", "SW_HIDE", "DestroyWindow", "procSetWindowRgn"} {
		if strings.Contains(src, bad) {
			t.Errorf("notice_windows.go names %q", bad)
		}
	}
	// the fold only moves forward: Start once, Unfold only on a click
	if strings.Count(src, "s.fold.Start(") != 1 || strings.Count(src, "s.fold.Unfold(") != 1 {
		t.Error("the fold is set somewhere other than the start and the click")
	}
	if !regexp.MustCompile(`case wmLButtonUp:\s*\n\s*s\.fold\.Unfold`).MatchString(src) {
		t.Error("a click does something other than open it")
	}
	if !regexp.MustCompile(`case wmClose, wmSysCommand:\s*\n\s*return 0`).MatchString(src) {
		t.Error("WM_CLOSE / WM_SYSCOMMAND are not ignored")
	}
	if !strings.Contains(src, "wp.Flags &^= swpHideWindow") {
		t.Error("a request to hide it is not refused")
	}
}

// ShapeFor against a letter of a known width: a line is as many letters as fit.
func wrap(letters, dpi int32) (func(w, pt int32) int32, func(w int32) int32) {
	lines := func(n, w, letter, line int32) int32 {
		per := max(w/Scale(letter, dpi), 1)
		return (n + per - 1) / per * Scale(line, dpi)
	}
	return func(w, pt int32) int32 { return lines(letters, w, pt*7/10, pt*18/10) },
		func(w int32) int32 { return lines(80, w, 6, 15) }
}

func TestShapeForSeveralPeople(t *testing.T) {
	for _, c := range []struct {
		what                    string
		w, h, dpi, letters      int32
		wide, small, hint, fits bool
	}{
		{"two people, 1920x1080", 1896, 1016, 96, 200, false, false, true, true},
		{"five people, 1920x1080", 1896, 1016, 96, 900, true, false, true, true},
		{"five people, 1280x720 at 200%", 1232, 576, 192, 900, true, false, true, true},
		{"more than there can be, 1280x720 at 200%", 1232, 576, 192, 1500, true, true, false, true},
		{"nothing helps", 400, 100, 192, 1500, true, true, false, false},
	} {
		text, hint := wrap(c.letters, c.dpi)
		s := ShapeFor(c.w, c.h, c.dpi, text, hint)
		if s.W > c.w || s.Fits != c.fits || s.Hint != c.hint || (s.Pt < 10) != c.small || (c.w > 400 && (s.W > Scale(PanelWidthDIP, c.dpi)) != c.wide) {
			t.Errorf("%s: %+v", c.what, s)
		}
	}
}

func TestFoldBeginsFoldedOrOpenForItsTime(t *testing.T) {
	now := time.Now()
	f := Fold{For: 8 * time.Second}
	f.StartFor(0, now)
	if f.Open(now) {
		t.Fatal("it begins open")
	}
	f.Unfold(now)
	if !f.Open(now.Add(7*time.Second)) || f.Open(now.Add(9*time.Second)) {
		t.Fatal("a click opens it for its own time")
	}
	f.StartFor(3*time.Second, now)
	if !f.Open(now.Add(2*time.Second)) || f.Open(now.Add(4*time.Second)) {
		t.Fatal("an open one stays for the time it had left")
	}
}

// A notice for several people that would leave a name out is not shown: its process ends before its window is seen.
func TestANoticeWithoutRoomForEveryNameIsRefused(t *testing.T) {
	for letters, want := range map[int32]error{200: nil, 100000: ErrNoRoom} {
		text, hint := wrap(letters, 192)
		if err := ShapeFor(1280-48, 720-96-48, 192, text, hint).Refused(); err != want {
			t.Errorf("%d letters: %v, want %v", letters, err, want)
		}
	}
	b, err := os.ReadFile("notice_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	asked, shown := strings.Index(src, "s.shape.Refused(); err != nil {\n\t\t\treturn err"), strings.Index(src, "procShowWindow.Call(hw")
	if asked < 0 || shown < asked {
		t.Error("the window is shown before it is known that every name fits")
	}
}
