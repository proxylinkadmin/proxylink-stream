// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const mayPasteAll = RightInput | RightClipToPC | RightFiles

var aPaste = Event{Kind: KindClipFiles, What: PasteFiles, Paste: 7, Count: 3}

func TestPasteFilesWire(t *testing.T) {
	if b := Encode(aPaste); !bytes.Equal(b, []byte{'f', 1, 0, 0, 0, 7, 0, 0, 0, 3}) {
		t.Fatalf("% x", b)
	}
	for _, e := range []Event{aPaste, {Kind: KindClipFiles, What: PastePicture, Paste: MaxPaste, Count: 1}, {Kind: KindClipFiles, What: PasteText, Paste: 1, Count: 1},
		{Kind: KindClipFiles, What: PasteFiles, Paste: 1, Count: 1<<32 - 1}} {
		got, err := Decode(Encode(e))
		if err != nil || got.What != e.What || got.Paste != e.Paste || got.Count != e.Count || Channel(got.Kind) != ChanIn {
			t.Errorf("%+v: %+v, %v", e, got, err)
		}
	}
	for name, b := range map[string][]byte{"short": {'f', 1, 0, 0, 0, 7, 0, 0, 0}, "long": {'f', 1, 0, 0, 0, 7, 0, 0, 0, 3, 0}, "nothing": {'f', 0, 0, 0, 0, 7, 0, 0, 0, 1},
		"a kind we do not have": {'f', 4, 0, 0, 0, 7, 0, 0, 0, 1}, "paste 0": {'f', 1, 0, 0, 0, 0, 0, 0, 0, 1}, "no files": {'f', 1, 0, 0, 0, 7, 0, 0, 0, 0},
		"two pictures": {'f', 2, 0, 0, 0, 7, 0, 0, 0, 2}, "two texts": {'f', 3, 0, 0, 0, 7, 0, 0, 0, 2}, "over the highest number": {'f', 1, 0x3b, 0x9a, 0xca, 0, 0, 0, 0, 1}} {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: understood", name)
		}
	}
	if Encode(Event{Kind: KindClipFiles, What: PastePicture, Paste: 1, Count: 2}) != nil {
		t.Error("two pictures were written")
	}
}

// Both words, and never a guest: at ingest's gate and at the PC.
func TestPasteFilesNeedsBothRights(t *testing.T) {
	for rights, want := range map[byte]Result{mayPasteAll: Pending, RightInput | RightClipToPC: NoRight, RightInput | RightFiles: NoRight,
		RightInput | RightClipFromPC | RightFiles: NoRight, mayPasteAll | RightGuest: NoRight, RightClipToPC | RightFiles: Pending} {
		r := newRoom(t, rights)
		g := r.all[0]
		r.want("the PC", g.send(aPaste), want)
		ch, msg := g.s.Seal(aPaste)
		_, _, _, res := NewGate(g.s.session, IngestKey(g.s.key), rights).Check(ch, msg, r.now)
		if want == Pending {
			want = Applied // "may go on"
		}
		r.want("ingest", res, want)
	}
}

func TestPasteFilesNeverInAHoldOrOnASecureDesktop(t *testing.T) {
	w, d := secureWorld(t, mayPasteAll, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	sendAt(w, key("KeyA", true), t0)
	if r := sendAt(w, aPaste, t0.Add(6*time.Second)); r != SecureDesktop {
		t.Fatalf("on Winlogon: %s", r)
	}
	d.input = "Default"
	back := t0.Add(10 * time.Second)
	sendAt(w, key("KeyA", true), back)
	if r := sendAt(w, aPaste, back.Add(SecureSettle/2)); r != SecureDesktop {
		t.Fatalf("inside the settle: %s", r)
	}
	at := back.Add(SecureSettle + 5*time.Second)
	if r := sendAt(w, aPaste, at); r != SecureDesktop {
		t.Fatalf("before the click: %s", r)
	}
	clickAt(w, w.app.Gen(), at.Add(time.Second))
	if r := sendAt(w, aPaste, at.Add(5*time.Second)); r != Pending {
		t.Fatalf("after the click: %s", r)
	}
}

// Rule 18 with files: the clipboard is one person's until their Ctrl+V went in, and for longer while the PC works.
func TestSeatsOnePasteOfFilesAtATime(t *testing.T) {
	r := newRoom(t, mayPasteAll, mayPasteAll)
	a, b := r.all[0], r.all[1]
	n := b.app.Foreign()
	r.want("A pastes", a.send(aPaste), Pending)
	r.want("B hears of it", b.app.Foreign(), n+1)
	r.want("B's files", b.send(aPaste), Busy)
	r.want("B's text", b.send(Event{Kind: KindClipPut, Units: []uint16{'a'}}), Busy)
	r.pass(PasteWork + 5*time.Second)
	r.want("the PC is still at it", b.send(aPaste), Busy)
	a.app.PasteDone(true, r.now)
	r.pass(PasteWait + time.Second)
	r.want("B after it", b.send(aPaste), Pending)
	b.app.PasteDone(false, r.now)
	r.pass(2 * time.Second)
	r.want("A after B's failed", a.send(aPaste), Pending)
}

func TestPasteFilesCap(t *testing.T) {
	r := newRoom(t, mayPasteAll)
	g := r.all[0]
	for i, want := range []Result{Pending, Pending, RateCapped} {
		r.want("one after the other", g.send(aPaste), want)
		_ = i
	}
	r.pass(2 * time.Second)
	r.want("later", g.send(aPaste), Pending)
}

// The key log says direction, kind and count.
func TestPasteFilesInTheKeyLog(t *testing.T) {
	var b bytes.Buffer
	t0 := time.Unix(1_800_000_000, 0)
	k := NewKeyLog(&b, t0, true)
	k.Forwarded(5, aPaste, t0)
	k.Answered(5, Applied, 0, 0, t0.Add(time.Second))
	k.Forwarded(6, Event{Kind: KindClipFiles, What: PastePicture, Paste: 8, Count: 1}, t0)
	k.Close(t0.Add(2 * time.Second))
	var l map[string]any
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &l) != nil {
		t.Fatal(b.String())
	}
	want := map[string]any{"t_ms": 1000.0, "sent_ms": 0.0, "seq": 5.0, "kind": "clipboard", "dir": "to_pc", "what": "files", "count": 3.0, "result": "applied"}
	if len(l) != len(want) {
		t.Errorf("more or less than it should say: %s", lines[0])
	}
	for f, v := range want {
		if l[f] != v {
			t.Errorf("%s: %v, want %v", f, l[f], v)
		}
	}
	if !strings.Contains(lines[1], `"what":"picture","count":1,"result":"no_answer"`) {
		t.Error(lines[1])
	}
}
