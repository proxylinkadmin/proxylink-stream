// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// Folders on the PC: placeholders, the first picture, the hold.

// What the placeholder call returned is a refusal only when its low
// byte is negative, whatever the rest of the register holds.
func TestPlaceholderModeRefusal(t *testing.T) {
	for _, c := range []struct {
		ret  uintptr
		want bool
	}{
		{0, false}, {1, false}, {2, false}, // the previous mode: default, disguise, expose
		{0xFF, true}, {0xFE, true}, // -1 invalid parameter, -2 no TEB
		{^uintptr(0), true},      // -1 sign-extended over the register
		{0xABCD00 | 0x02, false}, // junk above AL, a mode below
		{0xABCD00 | 0xFE, true},  // junk above AL, a refusal below
		{0x100, false},           // only junk: AL is 0
	} {
		if got := phcmRefused(c.ret); got != c.want {
			t.Errorf("phcmRefused(%#x) = %v, want %v", c.ret, got, c.want)
		}
	}
}

// Where placeholders could not be exposed, the listed folder answers
// "y" (unknown is true), the answer says "yu" (an entry without "y" is not
// known to be unsynced), and no entry claims a tag it could not read. Where
// they could, the answer is byte for byte what it was (no "yu").
func TestListingSaysWhenSyncedCannotBeRead(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Mkdir(dl + `\pinned`)
	fs.Tags[strings.ToLower(dl+`\pinned`)] = tagOD
	fs.Mkdir(dl + `\plain`)
	fs.Mkdir(dl + `\junction`)
	fs.Tags[strings.ToLower(dl+`\junction`)] = tagJunc

	r, seen := h.listing(KnownDownloads)
	if r != OK || bytes.Contains(seen, []byte(`"yu"`)) {
		t.Fatalf("exposed: %v %s", r, seen)
	}

	fs.Blind = true
	r, b := h.listing(KnownDownloads)
	if r != OK {
		t.Fatal(r)
	}
	var out struct {
		E  []Entry
		Y  bool `json:"y"`
		YU bool `json:"yu"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Y || !out.YU {
		t.Fatalf("a listing that could not read the tags must say y and yu: %s", b)
	}
	for _, e := range out.E {
		if e.Synced {
			t.Errorf("%s: y from a listing that could not read it", e.Name)
		}
		if e.Name == "junction" && !e.Link {
			t.Error("a junction is still a link (the disguise hides cloud tags only)")
		}
	}
	// the folder below: unknown too, never "not synced"
	if r, b = h.listing(KnownDownloads + `\plain`); r != OK || !bytes.Contains(b, []byte(`"y":true`)) || !bytes.Contains(b, []byte(`"yu":true`)) {
		t.Fatalf("plain, blind: %v %s", r, b)
	}
	fs.Blind = false
	if r, b = h.listing(KnownDownloads); r != OK || !bytes.Equal(b, seen) {
		t.Fatalf("exposed again: %v\n%s\n%s", r, b, seen)
	}
}

// Before this session's first frame went out no write is started
// (an upload or a make-folder): answered locked, nothing made, the batch
// pauses. Listing and a download read and are served.
func TestNoWriteBeforeTheSessionsFirstPicture(t *testing.T) {
	rg := newRig(t)
	var shown atomic.Bool
	rg.shown = shown.Load
	rg.start()
	rg.fs.Put(dl+`\there.txt`, []byte("there"))

	if r := rg.mkdir(KnownDownloads, "early", ""); r != Locked {
		t.Fatalf("a make-folder before the first picture: %v", r)
	}
	if _, r := rg.upload([]byte("x"), upOpts{folder: KnownDownloads, name: "early.txt"}); r != Locked {
		t.Fatalf("an upload before the first picture: %v", r)
	}
	if rg.fs.Has(dl+`\early`) || rg.fs.Has(dl+`\early.txt`) || rg.fs.Has(dl+`\early.txt`+PartSuffix) {
		t.Fatal("written before the first picture")
	}
	if n := rg.worker.Counts.BeforePicture; n != 2 {
		t.Fatalf("counted %d, want 2", n)
	}
	if r, _ := rg.list(1, KnownDownloads, rg.inputKey); r != OK {
		t.Fatalf("a listing before the first picture: %v", r)
	}
	if _, r, b := rg.download(KnownDownloads, "there.txt", 5); r != OK || string(b) != "there" {
		t.Fatalf("a download before the first picture: %v %q", r, b)
	}

	shown.Store(true)
	if r := rg.mkdir(KnownDownloads, "after", ""); r != OK {
		t.Fatalf("after the first picture: %v", r)
	}
	if _, r := rg.upload([]byte("x"), upOpts{folder: KnownDownloads, name: "after.txt"}); r != OK {
		t.Fatalf("an upload after the first picture: %v", r)
	}
	if BatchEffect(Locked, true) != BatchPauses {
		t.Fatal("locked pauses on the target too")
	}
}

// No picture yet is said before the hold (a
// session that has shown nothing has no click to wait for).
func TestNoPictureIsSaidBeforeTheHold(t *testing.T) {
	rg := newRig(t)
	var shown, held atomic.Bool
	held.Store(true)
	rg.shown, rg.held = shown.Load, held.Load
	rg.start()
	if r := rg.mkdir(KnownDownloads, "a", ""); r != Locked {
		t.Fatalf("no picture, held: %v", r)
	}
	shown.Store(true)
	if r := rg.mkdir(KnownDownloads, "a", ""); r != WaitingForClick {
		t.Fatalf("picture, held: %v", r)
	}
	rg.setDesk("Winlogon") // a secure desktop is said as locked, hold or not
	if r := rg.mkdir(KnownDownloads, "a", ""); r != Locked {
		t.Fatalf("secure desktop, held: %v", r)
	}
	rg.setDesk("Default")
	held.Store(false)
	if r := rg.mkdir(KnownDownloads, "a", ""); r != OK {
		t.Fatalf("open: %v", r)
	}
	if rg.fs.Has(dl+`\a`) == false {
		t.Fatal("not made")
	}
}

// The hold's word pauses a batch wherever it comes, neither counts
// nor breaks a run of denied answers, and a download is not held by it.
func TestWaitingForClickIsAPause(t *testing.T) {
	for _, onTarget := range []bool{false, true} {
		if a := BatchEffect(WaitingForClick, onTarget); a != BatchPauses {
			t.Fatalf("on target %v: %v", onTarget, a)
		}
	}
	var b BatchStopper
	seq := []struct {
		r    Result
		want BatchAct
	}{{Denied, BatchGoesOn}, {WaitingForClick, BatchPauses}, {Denied, BatchGoesOn}, {WaitingForClick, BatchPauses}, {Denied, BatchStops}}
	for i, s := range seq {
		if got := b.Next(s.r, false); got != s.want {
			t.Fatalf("step %d (%v): %v, want %v", i, s.r, got, s.want)
		}
	}
	if !WaitingForClick.Valid() || Result(resultCount).Valid() {
		t.Fatal("the closed list")
	}

	rg := newRig(t)
	var held atomic.Bool
	held.Store(true)
	rg.held = held.Load
	rg.start()
	rg.fs.Put(dl+`\there.txt`, []byte("there"))
	if _, r, got := rg.download(KnownDownloads, "there.txt", 5); r != OK || string(got) != "there" {
		t.Fatalf("a download in the hold: %v %q", r, got)
	}
}
