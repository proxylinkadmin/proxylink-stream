// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package notice

import (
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

func TestPressIsDownAndUpOnTheButton(t *testing.T) {
	var p Press
	if p.Up(true) {
		t.Error("up alone")
	}
	p.Down(true)
	if p.Up(false) || p.Up(true) {
		t.Error("let go beside it")
	}
	p.Down(false)
	if p.Up(true) {
		t.Error("pressed beside it")
	}
	p.Down(true)
	if !p.Up(true) || p.Up(true) {
		t.Error("one press is one press")
	}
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

// Only a support notice has the button, and ExitEnd comes from nowhere but a press on it.
func TestOnlyTheButtonEndsTheSession(t *testing.T) {
	b, err := os.ReadFile("notice_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Count(s, "os.Exit(") != 1 || !strings.Contains(s, "if s.press.Up(on) {\n\t\t\tos.Exit(ExitEnd)") {
		t.Error("the notice ends itself somewhere else")
	}
	if !strings.Contains(s, "func Show(text, mark string) error { return show(text, mark, Language(), nil) }") {
		t.Error("a managed PC's notice has a button")
	}
}
