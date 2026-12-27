// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"fmt"
	"testing"
	"time"
)

// Input on Windows' secure desktop (sign-in, the Ctrl+Alt+Del menu, a
// UAC prompt), only where the streamer allows it, never in the first
// SecureSettle after a switch, never Ctrl+Alt+Del or the clipboard there.

func sendAt(w *world, e Event, now time.Time) Result {
	ch, msg := w.s.Seal(e)
	fwd, _, _, gr := w.gate.Check(ch, msg, now)
	if fwd == nil {
		return gr
	}
	_, _, pr, _ := w.app.Apply(fwd, now)
	return pr
}

func secureWorld(t *testing.T, rights byte, allow ...string) (*world, *deskSim) {
	d := &deskSim{input: "Default"}
	w := newWorld(t, rights)
	w.app = NewApplier(w.sess, w.key, rights, 1920, 1080, d, func() time.Time { return w.exp })
	w.app.AllowSecureDesktops(allow...)
	return w, d
}

func TestWithoutAllowanceTheSecureDesktopIsRefused(t *testing.T) {
	w, d := secureWorld(t, RightInput)
	t0 := time.Now()
	d.input = "Winlogon"
	for i := 0; i < 5; i++ {
		at := t0.Add(time.Duration(i) * 2 * time.Second)
		if r := sendAt(w, key("KeyA", true), at); r != SecureDesktop {
			t.Fatalf("key %d: %s", i, r)
		}
		sendAt(w, key("KeyA", false), at)
	}
	if len(d.delivered) != 0 {
		t.Fatalf("delivered %v", d.delivered)
	}
	if !w.app.OnSecureDesktop() {
		t.Fatal("OnSecureDesktop false on Winlogon")
	}
}

// clickAt: a left click (down and up) naming gen, at a point inside the picture.
func clickAt(w *world, gen uint16, at time.Time) Result {
	r := sendAt(w, Event{Kind: KindButton, Gen: gen, X: 10, Y: 10, Button: BtnLeft, Down: true}, at)
	sendAt(w, Event{Kind: KindButton, Gen: gen, X: 10, Y: 10, Button: BtnLeft, Down: false}, at)
	return r
}

func TestOnAnAllowedSecureDesktopKeysGoThereAfterTheSettleAndAClick(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	if r := sendAt(w, key("KeyA", true), t0); r != Applied {
		t.Fatalf("Default: %s", r)
	}
	sendAt(w, key("KeyA", false), t0)
	// A prompt comes up: the first second refuses everything.
	d.input = "Winlogon"
	t1 := t0.Add(100 * time.Millisecond)
	if r := sendAt(w, key("Enter", true), t1); r != SecureDesktop {
		t.Fatalf("inside the settle: %s", r)
	}
	if w.app.HoldWord(t1) != HoldWait {
		t.Fatalf("word %q", w.app.HoldWord(t1))
	}
	if r := sendAt(w, key("Enter", false), t1.Add(SecureSettle-time.Millisecond)); r != SecureDesktop {
		t.Fatalf("at the end of the settle: %s", r)
	}
	if r := clickAt(w, w.app.Gen(), t1.Add(SecureSettle-time.Millisecond)); r != SecureDesktop {
		t.Fatalf("a click inside the settle: %s", r)
	}
	// After the settle, keys still wait for a click: time alone never lets them through.
	t2 := t1.Add(SecureSettle)
	for i := 0; i < 3; i++ {
		at := t2.Add(time.Duration(i) * 10 * time.Second)
		if r := sendAt(w, key("KeyB", true), at); r != SecureDesktop {
			t.Fatalf("key %d before the click: %s", i, r)
		}
		if r := sendAt(w, Event{Kind: KindText, Units: []uint16{'p'}}, at); r != SecureDesktop {
			t.Fatalf("text %d before the click: %s", i, r)
		}
	}
	if w.app.HoldWord(t2) != HoldClick || !w.app.OnSecureDesktop() {
		t.Fatalf("word %q", w.app.HoldWord(t2))
	}
	if got := d.on("Winlogon"); len(got) != 0 {
		t.Fatalf("reached Winlogon before the click: %v", got)
	}
	t3 := t2.Add(30 * time.Second)
	if r := clickAt(w, w.app.Gen(), t3); r != Applied {
		t.Fatalf("the click: %s", r)
	}
	if w.app.HoldWord(t3) != "" || !w.app.TakeHoldChange() {
		t.Fatal("the click did not end the wait")
	}
	if r := sendAt(w, key("KeyB", true), t3); r != Applied {
		t.Fatalf("after the click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindText, Units: []uint16{'p', 'w'}}, t3); r != Applied {
		t.Fatalf("text after the click: %s", r)
	}
	if got := d.on("Winlogon"); len(got) != 7 { // click down and up, key down, two characters down and up
		t.Fatalf("on Winlogon: %v", got)
	}
	if !w.app.OnSecureDesktop() {
		t.Fatal("OnSecureDesktop false")
	}
	if w.app.SecureApplied != 4 { // two buttons, the key, the text
		t.Fatalf("SecureApplied %d", w.app.SecureApplied)
	}
}

func TestClicksOnTheSecureDesktopNameItsGeneration(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	click := func(gen uint16, at time.Time) Result {
		return sendAt(w, Event{Kind: KindButton, Gen: gen, X: 10, Y: 10, Button: BtnLeft, Down: true}, at)
	}
	// The first look sees the change (inside the settle): refused, generation moved.
	if r := sendAt(w, key("KeyA", true), t0); r != SecureDesktop {
		t.Fatalf("settle: %s", r)
	}
	later := t0.Add(SecureSettle + time.Millisecond)
	if r := click(1, later); r != StaleGen {
		t.Fatalf("old generation: %s", r)
	}
	if r := click(w.app.Gen(), later); r != Applied {
		t.Fatalf("new generation: %s", r)
	}
	if len(d.on("Winlogon")) != 1 {
		t.Fatalf("on Winlogon: %v", d.delivered)
	}
}

func TestNeverTheClipboardOnTheSecureDesktopButCtrlAltDelAfterTheSettle(t *testing.T) {
	w, d := secureWorld(t, RightInput|RightClipToPC|RightClipFromPC, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	sendAt(w, key("KeyA", true), t0) // sees the change
	at := t0.Add(6 * time.Second)    // one Ctrl+Alt+Del per 5 s
	// Ctrl+Alt+Del is the service's work there too (a locked screen asks for it), after the settle.
	if r := sendAt(w, Event{Kind: KindSAS}, t0.Add(SecureSettle/2)); r != SecureDesktop {
		t.Fatalf("SAS inside the settle: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindSAS}, at); r != Pending {
		t.Fatalf("SAS: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipPut, Units: []uint16{'x'}}, at.Add(time.Second)); r != SecureDesktop {
		t.Fatalf("clip put: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipGet}, at.Add(2*time.Second)); r != SecureDesktop {
		t.Fatalf("clip get: %s", r)
	}
	// On Default the same messages are the service's work, as before (after the settle of the way back).
	d.input = "Default"
	sendAt(w, key("KeyA", true), at.Add(10*time.Second)) // sees the change
	at = at.Add(20 * time.Second)
	if r := sendAt(w, Event{Kind: KindSAS}, at); r != Pending {
		t.Fatalf("SAS on Default: %s", r)
	}
	// The clipboard waits for the click that ends the hold (TestNoClipboardInTheHoldOnTheUsersDesktop).
	clickAt(w, w.app.Gen(), at)
	if r := sendAt(w, Event{Kind: KindClipPut, Units: []uint16{'x'}}, at.Add(time.Second)); r != Pending {
		t.Fatalf("clip put on Default: %s", r)
	}
}

// Back on the user's desktop the clipboard stays closed until the click that
// ends the hold: the technician may still see the sign-in picture and paste a
// password, which must not land on the user's clipboard.
func TestNoClipboardInTheHoldOnTheUsersDesktop(t *testing.T) {
	w, d := secureWorld(t, RightInput|RightClipToPC|RightClipFromPC, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	sendAt(w, key("KeyA", true), t0) // sees the change
	d.input = "Default"
	back := t0.Add(10 * time.Second)
	sendAt(w, key("KeyA", true), back) // sees the way back
	// inside the settle
	if r := sendAt(w, Event{Kind: KindClipPut, Units: []uint16{'p', 'w'}}, back.Add(SecureSettle/2)); r != SecureDesktop {
		t.Fatalf("clip put inside the settle: %s", r)
	}
	// after the settle, before the click
	at := back.Add(SecureSettle + time.Second)
	if !w.app.WaitsForClick() {
		t.Fatal("not waiting for the click")
	}
	if r := sendAt(w, Event{Kind: KindClipPut, Units: []uint16{'p', 'w'}}, at); r != SecureDesktop {
		t.Fatalf("clip put before the click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipGet}, at.Add(time.Second)); r != SecureDesktop {
		t.Fatalf("clip get before the click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipGet, CopyKey: 1}, at.Add(2*time.Second)); r != SecureDesktop {
		t.Fatalf("clip get naming a key before the click: %s", r)
	}
	if !w.app.OnSecureDesktop() {
		t.Fatal("a clipboard message refused in the hold is not marked as one")
	}
	// the click on the new picture ends the hold
	if r := clickAt(w, w.app.Gen(), at.Add(3*time.Second)); r != Applied {
		t.Fatalf("click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipPut, Units: []uint16{'x'}}, at.Add(4*time.Second)); r != Pending {
		t.Fatalf("clip put after the click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindClipGet}, at.Add(5*time.Second)); r != Pending {
		t.Fatalf("clip get after the click: %s", r)
	}
}

func TestOnlyTheNamedSecureDesktopsAndNeverAnUnreadableOne(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon", "Default", "")
	t0 := time.Now()
	for i, name := range []string{"Screen-saver", "", "winlogon", "Disconnect"} {
		d.input = name
		at := t0.Add(time.Duration(i) * 5 * time.Second)
		sendAt(w, key("KeyA", true), at)
		if r := sendAt(w, key("KeyA", false), at.Add(2*SecureSettle)); r != SecureDesktop {
			t.Fatalf("%q: %s", name, r)
		}
	}
	if len(d.delivered) != 0 {
		t.Fatalf("delivered %v", d.delivered)
	}
	if w.app.InputAllowedOn("") || !w.app.InputAllowedOn("Winlogon") || !w.app.InputAllowedOn("Default") {
		t.Fatal("InputAllowedOn")
	}
}

// The approval rule still holds with the secure desktop allowed: an approval for Default
// never sends to Winlogon, even when Winlogon itself is allowed.
func TestAnApprovalForDefaultNeverReachesAnAllowedWinlogon(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	d.afterApprove = func(d *deskSim) { d.input = "Winlogon" }
	if r := sendAt(w, key("KeyA", true), time.Now()); r != SecureDesktop {
		t.Fatalf("got %s", r)
	}
	if len(d.on("Winlogon")) != 0 {
		t.Fatalf("reached Winlogon: %v", d.delivered)
	}
}

// A key held on Default is released on Default when a prompt comes up (the
// key-ups go where the keys went down), not typed into the prompt.
func TestAHeldKeyIsLetGoOnTheDesktopItWentDownOn(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	if r := sendAt(w, key("ShiftLeft", true), t0); r != Applied {
		t.Fatalf("down: %s", r)
	}
	d.input = "Winlogon"
	w.app.Tick(t0.Add(500 * time.Millisecond))
	if w.app.Held() != 0 {
		t.Fatalf("held %d", w.app.Held())
	}
	if len(d.on("Winlogon")) != 0 {
		t.Fatalf("reached Winlogon: %v", d.delivered)
	}
}

func TestTickSaysWhenTheSettleEnds(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	if !w.app.Tick(t0) {
		t.Fatal("the switch itself is a change")
	}
	if !w.app.Settling(t0) {
		t.Fatal("not settling right after the switch")
	}
	if w.app.Tick(t0.Add(SecureSettle / 2)) {
		t.Fatal("no change half way")
	}
	if !w.app.Tick(t0.Add(SecureSettle + time.Millisecond)) {
		t.Fatal("the end of the settle is a change of what the page shows")
	}
	if w.app.Settling(t0.Add(SecureSettle + time.Millisecond)) {
		t.Fatal("still settling")
	}
}

// A burst typed for the user's desktop that arrives late (a retransmission, a slow picture): time alone
// never lets it into the prompt. A click on the OLD picture does not open the way, nor does a move on
// the new one; a wheel turn on the new one does.
func TestALateBurstNeverReachesAPromptWithoutAClickOnIt(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	old := w.app.Gen()
	d.input = "Winlogon"
	w.app.Tick(t0) // the PC sees the prompt
	late := t0.Add(1500 * time.Millisecond)
	for _, k := range []string{"KeyY", "Enter"} {
		if r := sendAt(w, key(k, true), late); r != SecureDesktop {
			t.Fatalf("%s 1.5 s after the switch: %s", k, r)
		}
		sendAt(w, key(k, false), late)
	}
	if r := clickAt(w, old, late); r != StaleGen {
		t.Fatalf("a click on the old picture: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindMove, Gen: w.app.Gen(), X: 5, Y: 5}, late); r != Applied {
		t.Fatalf("a move: %s", r)
	}
	if r := sendAt(w, key("Enter", true), late.Add(time.Second)); r != SecureDesktop {
		t.Fatalf("after a move and a stale click: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindWheel, Gen: w.app.Gen(), X: 5, Y: 5, DY: 120}, late.Add(time.Second)); r != Applied {
		t.Fatalf("a wheel turn: %s", r)
	}
	if r := sendAt(w, key("KeyQ", true), late.Add(time.Second)); r != Applied {
		t.Fatalf("after the wheel turn: %s", r)
	}
	if got := fmt.Sprint(d.on("Winlogon")); got != "[Winlogon:move Winlogon:wheel Winlogon:key 10 true]" {
		t.Fatalf("reached Winlogon: %s (only the move, the wheel turn and the key after it)", got)
	}
}

// The way OUT: when the secure screen closes (signed in, the prompt answered, timed out or refused by
// the person at the PC), what was still being typed into it must not land in the user's window, and
// the key log keeps it as dots.
func TestLeavingTheSecureScreenHoldsTheRestOfThePassword(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	w.app.Tick(t0)
	t1 := t0.Add(2 * time.Second)
	clickAt(w, w.app.Gen(), t1)
	if r := sendAt(w, key("KeyP", true), t1); r != Applied {
		t.Fatalf("typing into the prompt: %s", r)
	}
	sendAt(w, key("KeyP", false), t1)
	d.input = "Default"
	t2 := t1.Add(200 * time.Millisecond)
	for _, k := range []string{"KeyW", "Enter"} {
		if r := sendAt(w, key(k, true), t2); r != SecureDesktop {
			t.Fatalf("%s 200 ms after the way back: %s", k, r)
		}
		if !w.app.OnSecureDesktop() {
			t.Fatalf("%s: not a password field", k)
		}
	}
	t3 := t2.Add(3 * time.Second)
	if r := sendAt(w, Event{Kind: KindText, Units: []uint16{'x'}}, t3); r != SecureDesktop || !w.app.OnSecureDesktop() {
		t.Fatalf("text after the settle, before a click: %s %v", r, w.app.OnSecureDesktop())
	}
	if got := d.on("Default"); len(got) != 0 {
		t.Fatalf("reached the user's desktop: %v", got)
	}
	clickAt(w, w.app.Gen(), t3)
	if r := sendAt(w, key("KeyW", true), t3); r != Applied || w.app.OnSecureDesktop() {
		t.Fatalf("after the click on the user's desktop: %s %v", r, w.app.OnSecureDesktop())
	}
}

// A session that STARTS on the secure screen (a reconnect while a prompt came up in the gap) starts in
// the hold: its keys wait for the settle and a click like any others.
func TestASessionThatStartsOnTheSecureScreenStartsInTheHold(t *testing.T) {
	d := &deskSim{input: "Winlogon"}
	w := newWorld(t, RightInput)
	w.app = NewApplier(w.sess, w.key, RightInput, 1920, 1080, d, func() time.Time { return w.exp })
	w.app.AllowSecureDesktops("Winlogon")
	t0 := time.Now()
	w.app.Begin(t0)
	if w.app.HoldWord(t0) != HoldWait || !w.app.TakeHoldChange() {
		t.Fatalf("word %q", w.app.HoldWord(t0))
	}
	if r := sendAt(w, key("Enter", true), t0.Add(100*time.Millisecond)); r != SecureDesktop {
		t.Fatalf("at the start: %s", r)
	}
	if r := sendAt(w, key("Enter", true), t0.Add(5*time.Second)); r != SecureDesktop {
		t.Fatalf("later, no click: %s", r)
	}
	if r := clickAt(w, w.app.Gen(), t0.Add(5*time.Second)); r != Applied {
		t.Fatalf("click: %s", r)
	}
	if r := sendAt(w, key("Enter", true), t0.Add(5*time.Second)); r != Applied {
		t.Fatalf("after the click: %s", r)
	}
	// Without Begin the first Apply takes the first look itself.
	d2 := &deskSim{input: "Winlogon"}
	w2 := newWorld(t, RightInput)
	w2.app = NewApplier(w2.sess, w2.key, RightInput, 1920, 1080, d2, func() time.Time { return w2.exp })
	w2.app.AllowSecureDesktops("Winlogon")
	if r := sendAt(w2, key("Enter", true), t0.Add(5*time.Second)); r != SecureDesktop {
		t.Fatalf("first message, no Begin: %s", r)
	}
	// A session that starts on Default has no hold.
	w3, _ := secureWorld(t, RightInput, "Winlogon")
	w3.app.Begin(t0)
	if r := sendAt(w3, key("KeyA", true), t0); r != Applied || w3.app.Holding(t0) {
		t.Fatalf("Default at the start: %s", r)
	}
}

// Without secure desktops (a build that never types there) the old rule holds byte for byte: no hold on
// the way back, no click needed.
func TestWithoutSecureDesktopsTheWayBackHasNoHold(t *testing.T) {
	w, d := secureWorld(t, RightInput)
	t0 := time.Now()
	d.input = "Winlogon"
	w.app.Tick(t0)
	d.input = "Default"
	if r := sendAt(w, key("KeyA", true), t0.Add(10*time.Millisecond)); r != Applied {
		t.Fatalf("got %s", r)
	}
	if w.app.HoldWord(t0) != "" || !w.app.SettleEnds().IsZero() || w.app.OnSecureDesktop() {
		t.Fatal("a hold without secure desktops")
	}
}

// Only a button press or a wheel turn ends the wait for a click: the page sends button-ups by
// itself (the window lost the focus, the page was hidden) for a button held through the change,
// and such an up was never aimed at the new picture.
func TestAButtonUpDoesNotEndTheWaitForAClick(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	d.input = "Winlogon"
	sendAt(w, key("KeyA", true), t0) // the change is seen: the settle starts
	t1 := t0.Add(SecureSettle + time.Millisecond)
	up := Event{Kind: KindButton, Gen: w.app.Gen(), X: 10, Y: 10, Button: BtnLeft}
	sendAt(w, up, t1)
	if w.app.HoldWord(t1) != HoldClick {
		t.Fatalf("after a button-up the word is %q", w.app.HoldWord(t1))
	}
	if r := sendAt(w, key("KeyB", true), t1); r != SecureDesktop {
		t.Fatalf("a key after a button-up: %s", r)
	}
	if r := sendAt(w, Event{Kind: KindWheel, Gen: w.app.Gen(), X: 10, Y: 10, DY: -1}, t1); r != Applied {
		t.Fatalf("the wheel: %s", r)
	}
	if w.app.HoldWord(t1) != "" {
		t.Fatalf("after a wheel turn the word is %q", w.app.HoldWord(t1))
	}
	if r := sendAt(w, key("KeyB", false), t1); r != Applied {
		t.Fatalf("a key after the wheel turn: %s", r)
	}
}

// Where input may not reach the input desktop at all (a screen saver), the page is never asked
// for a click: the hold word is empty there, in the settle time and after it.
func TestNoHoldWordWhereInputMayNotGo(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	d.input = "Screen-saver"
	sendAt(w, key("KeyA", true), t0)
	for _, at := range []time.Time{t0.Add(100 * time.Millisecond), t0.Add(SecureSettle + time.Second)} {
		w.app.Tick(at)
		if got := w.app.HoldWord(at); got != "" {
			t.Fatalf("Screen-saver: word %q", got)
		}
	}
	// Back on an allowed desktop the hold is asked again.
	d.input = "Winlogon"
	t2 := t0.Add(5 * time.Second)
	w.app.Tick(t2)
	if got := w.app.HoldWord(t2); got != HoldWait {
		t.Fatalf("Winlogon: word %q", got)
	}
}

// While the caller says the picture is not of the new desktop yet, the hold stays in its settle
// however long it lasts: the word is wait, a click and a key are refused, and the click wait
// begins only once the caller says the picture came.
func TestTheSettleLastsWhileThePictureIsNotOfTheNewDesktop(t *testing.T) {
	w, d := secureWorld(t, RightInput, "Winlogon")
	t0 := time.Now()
	sendAt(w, key("KeyA", true), t0)
	sendAt(w, key("KeyA", false), t0)
	d.input = "Winlogon"
	t1 := t0.Add(100 * time.Millisecond)
	sendAt(w, key("Enter", true), t1) // the change is noticed here
	if !w.app.WaitPicture(true) || w.app.WaitPicture(true) {
		t.Fatal("WaitPicture must say when it changed")
	}
	for _, after := range []time.Duration{time.Second, 3 * time.Second, 6 * time.Second} {
		at := t1.Add(after)
		if w.app.HoldWord(at) != HoldWait || !w.app.Settling(at) {
			t.Fatalf("after %v: word %q", after, w.app.HoldWord(at))
		}
		if r := clickAt(w, w.app.Gen(), at); r != SecureDesktop {
			t.Fatalf("a click after %v: %s", after, r)
		}
	}
	w.app.WaitPicture(false)
	at := t1.Add(7 * time.Second)
	if w.app.HoldWord(at) != HoldClick {
		t.Fatalf("after the picture: %q", w.app.HoldWord(at))
	}
	if r := clickAt(w, w.app.Gen(), at); r != Applied {
		t.Fatalf("the click after the picture: %s", r)
	}
	if r := sendAt(w, key("KeyB", true), at); r != Applied {
		t.Fatalf("a key after the click: %s", r)
	}
}
