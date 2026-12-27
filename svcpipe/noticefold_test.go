// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/notice"
)

// Folded, the notice still says who.
func TestNoticeMarkSaysWho(t *testing.T) {
	cases := map[string]string{
		"Nikos P.":           "ProxyLink · NP",
		"Νίκος Παπαδόπουλος": "ProxyLink · ΝΠ",
		"anna":               "ProxyLink · AN",
		"Jean-Luc Picard":    "ProxyLink · JP",
		"Mary O'Neil":        "ProxyLink · MO",
		"A":                  "ProxyLink · A",
		"R2 D2":              "ProxyLink · RD",
		"&":                  "ProxyLink",
	}
	for in, want := range cases {
		if got := NoticeMark(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A new technician is a new session, so a new notice process (which begins
// unfolded), with the mark of the name the service verified.
func TestANewTechnicianStartsANewNotice(t *testing.T) {
	f := newFx(t)
	f.start(t, grant.View, "Anna K.")
	f.start(t, grant.View, "Nikos P.")
	if len(f.plat.notices) != 2 || f.plat.marks[0] != "ProxyLink · AK" || f.plat.marks[1] != "ProxyLink · NP" {
		t.Fatalf("notices %v marks %v", f.plat.notices, f.plat.marks)
	}
	if f.plat.ended != 1 {
		t.Fatalf("the first technician's notice was ended %d times, want 1", f.plat.ended)
	}
}

// New rights: the renew with other rights ENDS the session; the new
// start shows a new notice naming the new rights, unfolded.
func TestNewRightsAreANewNotice(t *testing.T) {
	f := newFx(t)
	f.start(t, grant.View, "Anna")
	f.srv.endSession(true) // what a renew with other rights does (TestS4...)
	f.start(t, grant.View|grant.Input, "Anna")
	if len(f.plat.notices) != 2 || f.plat.ended != 1 {
		t.Fatalf("notices %d ended %d", len(f.plat.notices), f.plat.ended)
	}
	if want := NoticeText("Anna", grant.View|grant.Input, "el"); f.plat.notices[1] != want {
		t.Fatalf("%s", f.plat.notices[1])
	}
}

// Something arrives (text put on this PC): the notice opens again, at most
// once per notice.UnfoldFor; never for a refused put, never with no session.
func TestTextArrivingOpensTheNoticeAgain(t *testing.T) {
	f := newFx(t)
	f.plat.helper = goodHelper
	put := func() input.Result {
		r, _ := f.srv.Handle(TClipPut, unitsBytes([]uint16{'h', 'i'}))
		return r
	}
	if put() != input.NoRight || f.plat.nudges != 0 {
		t.Fatal("a put with no session nudged the notice")
	}
	f.start(t, grant.View|grant.ClipFromPC, "A")
	if put() != input.NoRight || f.plat.nudges != 0 {
		t.Fatal("a refused put nudged the notice")
	}
	f.start(t, grant.View|grant.ClipToPC, "A")
	if put() != input.Applied || f.plat.nudges != 1 {
		t.Fatalf("an applied put: %d nudges", f.plat.nudges)
	}
	f.now = f.now.Add(notice.UnfoldFor - time.Millisecond)
	put()
	if f.plat.nudges != 1 {
		t.Fatal("nudged again while the notice is still open")
	}
	f.now = f.now.Add(time.Millisecond)
	put()
	if f.plat.nudges != 2 || f.srv.Counts.NoticeNudged != 2 {
		t.Fatalf("after %s: %d nudges", notice.UnfoldFor, f.plat.nudges)
	}
	f.srv.Handle(TEnd, []byte{0})
	if put() != input.NoRight || f.plat.nudges != 2 {
		t.Fatal("a nudge after the session ended")
	}
}

// Reading the PC's clipboard (a get) opens the notice again too, at most once
// per notice.UnfoldFor, shared with puts; never for a refused get.
func TestReadingTheClipboardOpensTheNoticeAgain(t *testing.T) {
	f := newFx(t)
	f.plat.helper = goodHelper
	get := func() input.Result {
		r, _ := f.srv.Handle(TClipGet, nil)
		return r
	}
	if get() != input.NoRight || f.plat.nudges != 0 {
		t.Fatal("a get with no session nudged the notice")
	}
	f.start(t, grant.View|grant.ClipToPC, "A")
	if get() != input.NoRight || f.plat.nudges != 0 {
		t.Fatal("a refused get nudged the notice")
	}
	f.start(t, grant.View|grant.ClipFromPC|grant.ClipToPC, "A")
	if get() != input.Applied || f.plat.nudges != 1 {
		t.Fatalf("an answered get: %d nudges", f.plat.nudges)
	}
	f.now = f.now.Add(notice.UnfoldFor - time.Millisecond)
	if r, _ := f.srv.Handle(TClipPut, unitsBytes([]uint16{'h'})); r != input.Applied || f.plat.nudges != 1 {
		t.Fatal("a put right after a get nudged again while the notice is open")
	}
	f.now = f.now.Add(time.Millisecond)
	get()
	if f.plat.nudges != 2 {
		t.Fatalf("after %s: %d nudges", notice.UnfoldFor, f.plat.nudges)
	}
}
