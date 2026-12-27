// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// deskSim models what decides the desktop-switch and short-insert cases on Windows: the injector thread is
// attached to ONE desktop; the Windows insert call inserts only while that desktop is the
// input desktop, and Windows may insert fewer events than given (short). It
// uses the real Deliver, as package inject does.
type deskSim struct {
	input     string // the input desktop now
	attached  string // the thread's desktop
	approved  string
	delivered []string // "desktop:event", what reached a desktop
	short     []int    // per insert call: insert at most this many (-1 = all)
	calls     [][]string
	// afterApprove / afterSend: the world moves (a lock, a UAC prompt)
	afterApprove func(*deskSim)
	afterSend    func(*deskSim, int)
	sends        int
}

func (d *deskSim) Desktop() string { return d.input }
func (d *deskSim) Approve(name string) error {
	d.approved = ""
	if d.input != name {
		return ErrDesktopChanged
	}
	d.attached, d.approved = name, name
	if d.afterApprove != nil {
		d.afterApprove(d)
	}
	return nil
}
func (d *deskSim) send(evs []string) error {
	if d.approved == "" || d.attached != d.approved {
		return &InsertError{M: len(evs), Changed: true}
	}
	return Deliver(evs, d.approved, func(rest []string) int {
		d.calls = append(d.calls, append([]string(nil), rest...))
		n := 0
		if d.attached == d.input {
			n = len(rest)
			if d.sends < len(d.short) && d.short[d.sends] >= 0 && d.short[d.sends] < n {
				n = d.short[d.sends]
			}
			for _, e := range rest[:n] {
				d.delivered = append(d.delivered, d.attached+":"+e)
			}
		}
		d.sends++
		if d.afterSend != nil {
			d.afterSend(d, n)
		}
		return n
	}, func() string { return d.input }, func() error {
		if d.input != d.approved {
			return ErrDesktopChanged
		}
		d.attached = d.input
		return nil
	})
}
func (d *deskSim) Key(s uint16, e, down bool) error {
	return d.send([]string{fmt.Sprintf("key %02x %v", s, down)})
}
func (d *deskSim) Text(u []uint16) error {
	evs := make([]string, 0, 2*len(u))
	for i, x := range u {
		evs = append(evs, fmt.Sprintf("%d down %c", i, rune(x)), fmt.Sprintf("%d up %c", i, rune(x)))
	}
	return d.send(evs)
}
func (d *deskSim) Move(x, y int32) error { return d.send([]string{"move"}) }
func (d *deskSim) Button(b byte, down, m bool, x, y int32) error {
	return d.send([]string{fmt.Sprintf("button %d %v", b, down)})
}
func (d *deskSim) Wheel(dy, dx int16, x, y int32) error { return d.send([]string{"wheel"}) }
func (d *deskSim) Geometry() (Rect, Rect, bool) {
	return Rect{0, 0, 1920, 1080}, Rect{0, 0, 1920, 1080}, true
}
func (d *deskSim) Layout() uint16 { return 0x0408 }

func (d *deskSim) on(desk string) []string {
	var out []string
	for _, e := range d.delivered {
		if strings.HasPrefix(e, desk+":") {
			out = append(out, e)
		}
	}
	return out
}

func simWorld(t *testing.T, d *deskSim) *world {
	w := newWorld(t, RightInput)
	w.app = NewApplier(w.sess, w.key, RightInput, 1920, 1080, d, func() time.Time { return w.exp })
	return w
}

// The input desktop becomes Winlogon between the applier's approval and
// the insert (a lock or a UAC prompt coming up mid-keystroke). Before the fix
// the injector re-attached to whatever was the input desktop and sent again,
// so the key landed on Winlogon. Now nothing reaches it.
func TestADesktopSwitchBetweenApproveAndSendNeverReachesWinlogon(t *testing.T) {
	d := &deskSim{input: "Default", attached: "Default"}
	d.afterApprove = func(d *deskSim) { d.input = "Winlogon" }
	w := simWorld(t, d)
	if _, p := w.send(key("KeyA", true)); p != SecureDesktop {
		t.Fatalf("key: %s", p)
	}
	if w.app.Held() != 0 {
		t.Fatal("a key the PC did not apply is counted as held")
	}
	// "Type text": the switch comes after part of the burst was inserted
	d2 := &deskSim{input: "Default", attached: "Default", short: []int{100}}
	d2.afterSend = func(d *deskSim, n int) { d.input = "Winlogon" }
	w2 := simWorld(t, d2)
	u := make([]uint16, MaxTextUnits)
	for i := range u {
		u[i] = 'a'
	}
	if _, p := w2.send(Event{Kind: KindText, Units: u}); p != InjectFailed {
		t.Fatalf("text: %s", p)
	}
	if n, m := w2.app.Partial(); n != 100 || m != 512 {
		t.Fatalf("partial %d of %d", n, m)
	}
	for _, s := range []*deskSim{d, d2} {
		if got := s.on("Winlogon"); len(got) != 0 {
			t.Fatalf("delivered to Winlogon: %v", got)
		}
		if s.attached == "Winlogon" {
			t.Fatal("the injector attached to Winlogon")
		}
	}
	// a click aimed at Default while the desktop switches: the same
	d3 := &deskSim{input: "Default", attached: "Default"}
	d3.afterApprove = func(d *deskSim) { d.input = "Winlogon" }
	w3 := simWorld(t, d3)
	if _, p := w3.send(Event{Kind: KindButton, Gen: 1, X: 10, Y: 10, Button: BtnLeft, Down: true}); p != SecureDesktop || len(d3.on("Winlogon")) != 0 {
		t.Fatalf("click: %s %v", p, d3.delivered)
	}
}

// Desktop switch, second half: the key-ups of a desktop change go to the desktop the keys
// went down on (or nowhere), never to the new one.
func TestTheKeyUpsOfADesktopChangeNeverGoToTheNewDesktop(t *testing.T) {
	d := &deskSim{input: "Default", attached: "Default"}
	w := simWorld(t, d)
	if _, p := w.send(key("ShiftLeft", true)); p != Applied {
		t.Fatal(p)
	}
	d.input = "Winlogon"
	if !w.app.Tick(time.Now()) {
		t.Fatal("the desktop change was not seen")
	}
	if w.app.Held() != 0 || d.attached != "Default" || len(d.on("Winlogon")) != 0 {
		t.Fatalf("held %d attached %s delivered %v", w.app.Held(), d.attached, d.delivered)
	}
	notes := w.app.TakeNotes()
	if len(notes) != 1 || notes[0].Ch != AckPCRelease || byte(notes[0].Result) != ReasonDesktopChange {
		t.Fatalf("notes %+v", notes)
	}
}

// A short insert sends ONLY the rest, once. Before the fix the whole
// slice was sent again, so the first n events were inserted twice.
func TestAPartialInsertResendsOnlyTheRest(t *testing.T) {
	in := []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
	var got []string
	calls := 0
	send := func(rest []string) int {
		calls++
		n := len(rest)
		if calls == 1 {
			n = 3
		}
		got = append(got, rest[:n]...)
		return n
	}
	err := Deliver(in, "Default", send, func() string { return "Default" }, func() error { return nil })
	if err != nil || strings.Join(got, "") != "0123456789" || calls != 2 {
		t.Fatalf("err %v calls %d got %v", err, calls, got)
	}
	// short twice: give up, nothing twice, the count is what was inserted
	got, calls = nil, 0
	send2 := func(rest []string) int { calls++; got = append(got, rest[:2]...); return 2 }
	err = Deliver(in, "Default", send2, func() string { return "Default" }, func() error { return nil })
	var ie *InsertError
	if !errors.As(err, &ie) || ie.N != 4 || ie.M != 10 || ie.Changed || strings.Join(got, "") != "0123" {
		t.Fatalf("err %v got %v", err, got)
	}
	// through the applier and the key log: inject_failed, "inserted 300 of 512"
	d := &deskSim{input: "Default", attached: "Default", short: []int{200, 100}}
	w := simWorld(t, d)
	u := make([]uint16, MaxTextUnits)
	for i := range u {
		u[i] = 'x'
	}
	now := time.Now()
	ch, msg := w.s.Seal(Event{Kind: KindText, Units: u})
	fwd, ev, seq, _ := w.gate.Check(ch, msg, now)
	kl := NewKeyLog(nil, now, true)
	kl.Forwarded(seq, ev, now)
	_, _, res, _ := w.app.Apply(fwd, now)
	n, m := w.app.Partial()
	if res != InjectFailed || n != 300 || m != 512 || len(d.delivered) != 300 {
		t.Fatalf("%s %d of %d, delivered %d", res, n, m, len(d.delivered))
	}
	seen := map[string]bool{}
	for _, e := range d.delivered {
		if seen[e] {
			t.Fatalf("inserted twice: %s", e)
		}
		seen[e] = true
	}
	kl.Ack(Ack{Ch: ChanIn, Seq: seq, Result: res, N: uint16(n), Of: uint16(m)}, now)
	l := kl.Lines()[0]
	if l.Result != "inject_failed" || l.Inserted == nil || *l.Inserted != 300 || l.Of != 512 {
		t.Fatalf("log line %+v", l)
	}
}

// Every release the PC makes by itself reaches the key log as a line by
// the PC with its reason, and the log's modifiers follow it. Before the fix
// the log kept saying "mods: ctrl" after the PC let go.
func TestPCMadeReleasesReachTheKeyLog(t *testing.T) {
	d := &deskSim{input: "Default", attached: "Default"}
	w := simWorld(t, d)
	t0 := time.Now()
	kl := NewKeyLog(nil, t0, true)
	send := func(e Event) Result {
		ch, msg := w.s.Seal(e)
		fwd, ev, seq, _ := w.gate.Check(ch, msg, t0)
		kl.Forwarded(seq, ev, t0)
		_, _, res, _ := w.app.Apply(fwd, t0)
		for _, n := range w.app.TakeNotes() {
			kl.Ack(n, t0)
		}
		kl.Ack(Ack{Ch: ChanIn, Seq: seq, Result: res}, t0)
		return res
	}
	notes := func() {
		for _, n := range w.app.TakeNotes() {
			kl.Ack(n, t0)
		}
	}
	last := func() Line { ls := kl.Lines(); return ls[len(ls)-1] }

	send(key("ControlLeft", true))
	d.input = "Winlogon" // a lock: the PC releases Ctrl by itself
	w.app.Tick(t0)
	notes()
	if l := last(); l.Kind != "release_all" || l.By != "pc" || l.Reason != "desktop_change" {
		t.Fatalf("desktop change line %+v", l)
	}
	d.input = "Default"
	w.app.Tick(t0)
	send(key("KeyC", true))
	if l := last(); len(l.Mods) != 0 {
		t.Fatalf("the log still says %v held after the PC released it", l.Mods)
	}
	send(key("KeyC", false))

	// held 30 s: one key, by name; the other modifier stays
	send(key("ShiftLeft", true))
	send(key("AltLeft", true))
	w.app.held[Key{Codes["ShiftLeft"].Scan, false}] = t0.Add(-HoldLimit - time.Second)
	w.app.held[Key{Codes["AltLeft"].Scan, false}] = t0
	w.app.Tick(t0)
	notes()
	if l := last(); l.Kind != "release" || l.Reason != "held_30s" || l.Code != "ShiftLeft" || strings.Join(l.Mods, ",") != "alt" {
		t.Fatalf("held line %+v", l)
	}
	// server release, stop, expiry: each a line, each once (a renew never narrows)
	w.app.ReleaseFor(ReasonServerRelease)
	notes()
	if l := last(); l.Reason != "server_release" || len(l.Mods) != 0 {
		t.Fatalf("server release %+v", l)
	}
	n0 := len(kl.Lines())
	w.app.ReleaseFor(ReasonServerRelease) // nothing held: no line
	notes()
	if len(kl.Lines()) != n0 {
		t.Fatal("a release of nothing was logged")
	}
	send(key("ControlLeft", true))
	w.app.ReleaseFor(ReasonStopped)
	notes()
	if l := last(); l.Reason != "stopped" {
		t.Fatalf("stopped %+v", l)
	}
	w2 := simWorld(t, &deskSim{input: "Default", attached: "Default"})
	ch, msg := w2.s.Seal(key("ControlLeft", true))
	fwd, _, _, _ := w2.gate.Check(ch, msg, t0)
	w2.app.Apply(fwd, t0)
	w2.exp = t0.Add(-time.Second)
	w2.app.Tick(t0)
	if n := w2.app.TakeNotes(); len(n) != 1 || byte(n[0].Result) != ReasonGrantExpired {
		t.Fatalf("expiry notes %+v", n)
	}
	w2.app.Tick(t0.Add(time.Second))
	if n := w2.app.TakeNotes(); len(n) != 0 {
		t.Fatal("expiry noted every second")
	}
	// the acknowledgement survives the wire
	b := AppendAck(nil, ReleaseAck(ReasonHeld30s, &Key{0x1d, true}))
	if a := ParseAcks(b); len(a) != 1 || a[0].Ch != AckPCRelease || a[0].N != 0x1d || a[0].Lang != 1 {
		t.Fatalf("parsed %+v", a)
	}
}

// Close writes the "no_answer" lines in sequence order (it walked a map).
func TestCloseWritesNoAnswerInOrder(t *testing.T) {
	t0 := time.Now()
	kl := NewKeyLog(nil, t0, true)
	for s := uint64(1); s <= 200; s++ {
		kl.Forwarded(s, Event{Kind: KindKey, Scan: 0x1e, Flags: FlagDown, Down: true}, t0)
	}
	kl.Close(t0)
	ls := kl.Lines()
	if len(ls) != 200 {
		t.Fatal(len(ls))
	}
	for i, l := range ls {
		if l.Seq != uint64(i+1) || l.Result != "no_answer" {
			t.Fatalf("line %d: seq %d %s", i, l.Seq, l.Result)
		}
	}
}

// The PC's clipboard text carries a tag under the input key; ingest
// (which holds only the ingest key) cannot make one, and any change shows.
func TestThePCsClipboardTextIsSigned(t *testing.T) {
	var sess [16]byte
	rand.Read(sess[:])
	k := make([]byte, 32)
	rand.Read(k)
	units := []uint16{'l', 's', ' ', '-', 'l'}
	b := AppendClipText(k, sess, 7, 0, 0, units)
	a, ok := ParseClipText(b)
	if !ok || a.Seq != 7 || string(rune(a.Units[0])) != "l" || !CheckClipText(k, sess, a) {
		t.Fatal("the PC's own text did not check")
	}
	with := func(f func(*ClipAnswer)) ClipAnswer { c := a; f(&c); return c }
	if CheckClipText(k, sess, with(func(c *ClipAnswer) { c.Units = []uint16{'r', 'm', ' ', '-', 'r'} })) {
		t.Fatal("changed text checked")
	}
	if CheckClipText(k, sess, with(func(c *ClipAnswer) { c.Seq++ })) {
		t.Fatal("another request's text checked")
	}
	var other [16]byte
	if CheckClipText(k, other, a) {
		t.Fatal("another session's text checked")
	}
	forged, _ := ParseClipText(AppendClipText(IngestKey(k), sess, 7, 0, 0, []uint16{'r'})) // what ingest could make
	if CheckClipText(k, sess, forged) {
		t.Fatal("ingest made a tag the page accepts")
	}
	if _, ok := ParseClipText(b[:len(b)-1]); ok {
		t.Fatal("a cut message parsed")
	}
}

// The copy key and the changed flag are under the tag, so
// neither ingest nor the edge can turn "not changed" into "changed", move an
// answer to another copy key, or add text to a "not changed" answer.
func TestTheCopyProofIsSigned(t *testing.T) {
	var sess [16]byte
	rand.Read(sess[:])
	k := make([]byte, 32)
	rand.Read(k)
	a, ok := ParseClipText(AppendClipText(k, sess, 9, 41, ClipChanged, []uint16{'x'}))
	if !ok || a.CopyKey != 41 || a.Flags != ClipChanged || !CheckClipText(k, sess, a) {
		t.Fatal("the PC's proof did not check")
	}
	no, _ := ParseClipText(AppendClipText(k, sess, 10, 41, 0, nil))
	if !CheckClipText(k, sess, no) || len(no.Units) != 0 {
		t.Fatal("an answer with no text (not changed) did not parse or check")
	}
	flip := no
	flip.Flags = ClipChanged
	if CheckClipText(k, sess, flip) {
		t.Fatal("not changed turned into changed")
	}
	moved := a
	moved.CopyKey = 42
	if CheckClipText(k, sess, moved) {
		t.Fatal("an answer moved to another copy key")
	}
	if _, ok := ParseClipText(AppendClipText(k, sess, 9, 41, 2, nil)); ok {
		t.Fatal("an unknown flag parsed")
	}
	// The first shape's label is not this one's: a PLCB1 page never takes it.
	if clipLabel == "PLCB1" {
		t.Fatal("the label did not change with the shape")
	}
}

// A get's copy key travels in its body, never as a zero.
func TestAGetCarriesItsCopyKey(t *testing.T) {
	for _, e := range []Event{{Kind: KindClipGet}, {Kind: KindClipGet, CopyKey: 1 << 40}} {
		b := Encode(e)
		d, err := Decode(b)
		if err != nil || d.CopyKey != e.CopyKey {
			t.Fatalf("%+v: %v %+v", e, err, d)
		}
	}
	if _, err := Decode([]byte{KindClipGet, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("a zero copy key decoded")
	}
	if _, err := Decode([]byte{KindClipGet, 1, 2, 3}); err == nil {
		t.Fatal("a short copy key decoded")
	}
}
