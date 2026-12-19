// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"
)

// rec is a fake Injector: it records every call, in order.
type rec struct {
	desk  string
	calls []string
	fail  bool
	geoOK bool
}

func (r *rec) Desktop() string { return r.desk }
func (r *rec) Approve(d string) error {
	if r.desk != d {
		return ErrDesktopChanged
	}
	return nil
}
func (r *rec) Key(s uint16, e, d bool) error {
	r.calls = append(r.calls, fmt.Sprintf("key %02x %v %v", s, e, d))
	return r.err()
}
func (r *rec) Text(u []uint16) error {
	r.calls = append(r.calls, fmt.Sprintf("text %d", len(u)))
	return r.err()
}
func (r *rec) Move(x, y int32) error {
	r.calls = append(r.calls, fmt.Sprintf("move %d %d", x, y))
	return r.err()
}
func (r *rec) Button(b byte, d, m bool, x, y int32) error {
	r.calls = append(r.calls, fmt.Sprintf("button %d %v", b, d))
	return r.err()
}
func (r *rec) Wheel(dy, dx int16, x, y int32) error {
	r.calls = append(r.calls, fmt.Sprintf("wheel %d %d", dy, dx))
	return r.err()
}
func (r *rec) Geometry() (Rect, Rect, bool) {
	return Rect{0, 0, 1920, 1080}, Rect{0, 0, 3840, 1080}, r.geoOK
}
func (r *rec) Layout() uint16 { return 0x0408 }
func (r *rec) err() error {
	if r.fail {
		return fmt.Errorf("fewer inserted")
	}
	return nil
}

type world struct {
	sess [16]byte
	key  []byte
	s    *Sealer
	gate *Gate
	inj  *rec
	app  *Applier
	exp  time.Time
}

func newWorld(t *testing.T, rights byte) *world {
	w := &world{key: make([]byte, 32), inj: &rec{desk: "Default", geoOK: true}, exp: time.Now().Add(time.Hour)}
	rand.Read(w.sess[:])
	rand.Read(w.key)
	w.s = NewSealer(w.sess, w.key)
	w.gate = NewGate(w.sess, IngestKey(w.key), rights)
	w.app = NewApplier(w.sess, w.key, rights, 1920, 1080, w.inj, func() time.Time { return w.exp })
	return w
}

// send: browser -> ingest -> PC; returns ingest's result and the PC's.
func (w *world) send(e Event) (Result, Result) {
	now := time.Now()
	ch, msg := w.s.Seal(e)
	fwd, _, _, gr := w.gate.Check(ch, msg, now)
	if fwd == nil {
		return gr, 0
	}
	_, _, pr, _ := w.app.Apply(fwd, now)
	return gr, pr
}

func key(code string, down bool) Event {
	k := Codes[code]
	f := byte(0)
	if down {
		f |= FlagDown
	}
	if k.Ext {
		f |= FlagExtended
	}
	return Event{Kind: KindKey, Flags: f, Scan: k.Scan, Down: down}
}

func TestAnAuthenticatedKeyIsApplied(t *testing.T) {
	w := newWorld(t, RightInput)
	if g, p := w.send(key("KeyA", true)); g != Applied || p != Applied {
		t.Fatalf("ingest %s, PC %s", g, p)
	}
	if g, p := w.send(key("AltRight", true)); g != Applied || p != Applied || w.inj.calls[1] != "key 38 true true" {
		t.Fatalf("AltGr: %s %s %v", g, p, w.inj.calls)
	}
	if w.app.Held() != 2 {
		t.Fatalf("held %d", w.app.Held())
	}
}

// THE three defects' first: what the edge or ingest can do with input.
func TestForgedInputIsRefused(t *testing.T) {
	w := newWorld(t, RightInput)
	body := Encode(key("KeyR", true))
	now := time.Now()

	// 1. The edge: it has neither key. Any message it makes fails ingest's MAC.
	edgeKey := make([]byte, 32)
	rand.Read(edgeKey)
	forged := SealRaw(w.sess, edgeKey, IngestKey(edgeKey), ChanIn, 1, body)
	if fwd, _, _, r := w.gate.Check(ChanIn, forged, now); fwd != nil || r != BadMAC {
		t.Fatalf("an edge-made message: %s", r)
	}
	// 2. Ingest (compromised) holds the ingest key and can pass its own
	// check: the PC still refuses, because ingest cannot make the PC's tag.
	ingestOnly := SealRaw(w.sess, make([]byte, 32), IngestKey(w.key), ChanIn, 1, body)
	c, err := CheckIngest(IngestKey(w.key), w.sess, ChanIn, ingestOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, r, _ := w.app.Apply(c.Forward(), now); r != BadMAC {
		t.Fatalf("an ingest-made message reached the PC as %s", r)
	}
	// 3. A real message with its body changed (Win+R instead of R) fails both.
	_, real := w.s.Seal(key("KeyR", true))
	tamp := bytes.Clone(real)
	tamp[HeaderLen+3] = 0x5B // scan: MetaLeft
	if _, _, _, r := w.gate.Check(ChanIn, tamp, now); r != BadMAC {
		t.Fatalf("a changed body passed ingest: %s", r)
	}
	c, _ = CheckIngest(IngestKey(w.key), w.sess, ChanIn, real)
	fwd := c.Forward()
	fwd[9+3] = 0x5B
	if _, _, r, _ := w.app.Apply(fwd, now); r != BadMAC {
		t.Fatalf("a changed body reached the PC as %s", r)
	}
	// 4. Another session's message (same key, other session id) fails.
	var other [16]byte
	rand.Read(other[:])
	xs := SealRaw(other, w.key, IngestKey(w.key), ChanIn, 1, body)
	if _, _, _, r := w.gate.Check(ChanIn, xs, now); r != BadMAC {
		t.Fatalf("another session's message: %s", r)
	}
	// 5. A key message sent on the move channel (moved by the edge).
	km := SealRaw(w.sess, w.key, IngestKey(w.key), ChanIn, 9, body)
	if _, _, _, r := w.gate.Check(ChanMove, km, now); r != BadMAC {
		t.Fatalf("a message moved to the other channel: %s", r)
	}
	if len(w.inj.calls) != 0 {
		t.Fatalf("something was injected: %v", w.inj.calls)
	}
}

func TestReplayIsRefusedAtIngestAndAtThePC(t *testing.T) {
	w := newWorld(t, RightInput)
	now := time.Now()
	ch, msg := w.s.Seal(key("KeyA", true))
	fwd, _, _, r := w.gate.Check(ch, msg, now)
	if r != Applied {
		t.Fatal(r)
	}
	if _, _, _, r := w.gate.Check(ch, msg, now); r != Replay {
		t.Fatalf("ingest took a replay: %s", r)
	}
	if _, _, r, _ := w.app.Apply(fwd, now); r != Applied {
		t.Fatal(r)
	}
	if _, _, r, _ := w.app.Apply(fwd, now); r != Replay {
		t.Fatalf("the PC took a replay (from a compromised ingest): %s", r)
	}
	// an old move after a newer one is dropped
	_, m1 := w.s.Seal(Event{Kind: KindMove, Gen: 1, X: 1, Y: 1})
	_, m2 := w.s.Seal(Event{Kind: KindMove, Gen: 1, X: 2, Y: 2})
	f2, _, _, _ := w.gate.Check(ChanMove, m2, now)
	if _, _, _, r := w.gate.Check(ChanMove, m1, now); r != Replay {
		t.Fatalf("an older move after a newer one: %s", r)
	}
	if _, _, r, _ := w.app.Apply(f2, now); r != Applied {
		t.Fatal(r)
	}
}

// A view-only grant: the PC has no key and applies nothing, whatever arrives.
func TestAViewOnlyGrantAppliesNothing(t *testing.T) {
	w := newWorld(t, 0)
	app := NewApplier(w.sess, nil, 0, 1920, 1080, w.inj, nil)
	ch, msg := w.s.Seal(key("KeyA", true))
	if fwd, _, _, r := w.gate.Check(ch, msg, time.Now()); fwd != nil || r != NoRight {
		t.Fatalf("ingest forwarded under a view grant: %s", r)
	}
	c, _ := CheckIngest(IngestKey(w.key), w.sess, ch, msg)
	if _, _, r, _ := app.Apply(c.Forward(), time.Now()); r != NoRight {
		t.Fatalf("the PC under a view grant: %s", r)
	}
	if len(w.inj.calls) != 0 {
		t.Fatal(w.inj.calls)
	}
	// clipboard rights alone: keys are refused at both
	w2 := newWorld(t, RightClipToPC)
	if g, _ := w2.send(key("KeyA", true)); g != NoRight {
		t.Fatalf("a key under a clipboard-only grant: %s", g)
	}
	c, _ = CheckIngest(IngestKey(w2.key), w2.sess, ChanIn, SealRaw(w2.sess, w2.key, IngestKey(w2.key), ChanIn, 5, Encode(key("KeyA", true))))
	if _, _, r, _ := w2.app.Apply(c.Forward(), time.Now()); r != NoRight {
		t.Fatalf("PC: %s", r)
	}
	if _, p := w2.send(Event{Kind: KindClipGet}); p != 0 {
		// ingest refuses first; nothing reached the PC
		t.Fatalf("a clipboard read without the right reached the PC: %s", p)
	}
}

func TestCapsCodesAndGeometry(t *testing.T) {
	w := newWorld(t, RightInput)
	// a scan code off the list
	bad := Event{Kind: KindKey, Flags: FlagDown, Scan: 0x6F}
	if g, _ := w.send(bad); g != BadCode {
		t.Fatalf("an unlisted scan code at ingest: %s", g)
	}
	wp := newWorld(t, RightInput)
	c, _ := CheckIngest(IngestKey(wp.key), wp.sess, ChanIn, SealRaw(wp.sess, wp.key, IngestKey(wp.key), ChanIn, 99, Encode(bad)))
	if _, _, r, _ := wp.app.Apply(c.Forward(), time.Now()); r != BadCode {
		t.Fatalf("an unlisted scan code at the PC: %s", r)
	}
	// stale generation and out of the picture
	if _, p := w.send(Event{Kind: KindButton, Gen: 7, X: 10, Y: 10, Button: BtnLeft, Down: true}); p != StaleGen {
		t.Fatalf("stale gen: %s", p)
	}
	if _, p := w.send(Event{Kind: KindButton, Gen: 1, X: 1920, Y: 10, Button: BtnLeft, Down: true}); p != OutOfPicture {
		t.Fatalf("x = width: %s", p)
	}
	w.inj.geoOK = false
	if _, p := w.send(Event{Kind: KindButton, Gen: 1, X: 5, Y: 5, Button: BtnLeft, Down: true}); p != NotDPIAware {
		t.Fatalf("no DPI awareness: %s", p)
	}
	w.inj.geoOK = true
	// the key cap: 40 at once pass, the rest within the same instant do not
	w2 := newWorld(t, RightInput)
	now := time.Now()
	n := 0
	for i := 0; i < 100; i++ {
		ch, m := w2.s.Seal(key("KeyA", i%2 == 0))
		if fwd, _, _, _ := w2.gate.Check(ch, m, now); fwd != nil {
			n++
		}
	}
	if n != 40 {
		t.Fatalf("%d keys passed ingest in one instant, want the burst of 40", n)
	}
}

// The PC's cap is its own: a compromised relay that forwards faster than the
// browser may send is still held to it.
func TestThePCCapsOnItsOwn(t *testing.T) {
	w := newWorld(t, RightInput)
	now := time.Now()
	ik := IngestKey(w.key)
	n := 0
	for i := 1; i <= 100; i++ {
		c, _ := CheckIngest(ik, w.sess, ChanIn, SealRaw(w.sess, w.key, ik, ChanIn, uint64(i), Encode(key("KeyA", i%2 == 1))))
		if _, _, r, _ := w.app.Apply(c.Forward(), now); r == Applied {
			n++
		}
	}
	if n != 40 {
		t.Fatalf("the PC applied %d, want 40", n)
	}
}

func TestSecureDesktopDropsAndReleases(t *testing.T) {
	w := newWorld(t, RightInput)
	w.send(key("ShiftLeft", true))
	w.inj.desk = "Winlogon"
	if _, p := w.send(key("KeyA", true)); p != SecureDesktop {
		t.Fatalf("on the secure desktop: %s", p)
	}
	if w.app.Held() != 0 || w.inj.calls[len(w.inj.calls)-1] != "key 2a false false" {
		t.Fatalf("Shift was not released on the desktop change: %v", w.inj.calls)
	}
	if w.app.Gen() != 2 {
		t.Fatalf("generation %d after a desktop change", w.app.Gen())
	}
	w.inj.desk = "Default"
	if _, p := w.send(Event{Kind: KindButton, Gen: 2, X: 1, Y: 1, Button: BtnLeft, Down: true}); p != StaleGen {
		// back on Default: the generation moved again, a click for gen 2 is stale
		t.Fatalf("after the switch back: %s", p)
	}
	if _, p := w.send(Event{Kind: KindButton, Gen: 3, X: 1, Y: 1, Button: BtnLeft, Down: true}); p != Applied {
		t.Fatalf("with the current generation: %s", p)
	}
}

func TestHeldKeysAreReleasedOnStopExpiryAndAfter30s(t *testing.T) {
	w := newWorld(t, RightInput)
	w.send(key("ControlLeft", true))
	w.send(Event{Kind: KindButton, Gen: 1, X: 1, Y: 1, Button: BtnRight, Down: true})
	w.app.Stop()
	if w.app.Held() != 0 {
		t.Fatal("held after Stop")
	}
	if _, p := w.send(key("KeyA", true)); p != Stopped {
		t.Fatalf("after Stop: %s", p)
	}
	// expiry
	w2 := newWorld(t, RightInput)
	w2.send(key("ShiftLeft", true))
	w2.exp = time.Now().Add(-time.Second)
	if _, p := w2.send(key("KeyA", true)); p != Expired || w2.app.Held() != 0 {
		t.Fatalf("after expiry: %s held %d", p, w2.app.Held())
	}
	// 30 s with no repeat
	w3 := newWorld(t, RightInput)
	w3.send(key("KeyZ", true))
	w3.app.Tick(time.Now().Add(HoldLimit + time.Second))
	if w3.app.Held() != 0 {
		t.Fatal("a key held past the limit was not released")
	}
}

func TestGeometryLandsOnEveryPixel(t *testing.T) {
	virts := []Rect{{0, 0, 1920, 1080}, {-1920, 0, 3840, 1080}, {0, -200, 4480, 1640}}
	outs := []Rect{{0, 0, 1920, 1080}, {0, 0, 1920, 1080}, {0, 0, 2560, 1440}}
	for i := range virts {
		for x := 0; x < int(outs[i].W); x += 7 {
			for _, y := range []int{0, 1, int(outs[i].H) / 2, int(outs[i].H) - 1} {
				nx, ny, ok := Absolute(uint16(x), uint16(y), int(outs[i].W), int(outs[i].H), outs[i], virts[i])
				if !ok {
					t.Fatalf("%d,%d refused", x, y)
				}
				px, py := Back(nx, ny, virts[i])
				if px != outs[i].Left+int32(x) || py != outs[i].Top+int32(y) {
					t.Fatalf("virt %v: %d,%d landed on %d,%d", virts[i], x, y, px, py)
				}
			}
		}
	}
}

func TestDecodeRefusesEverythingOdd(t *testing.T) {
	for _, b := range [][]byte{nil, {'k'}, {'k', 8, 0, 1}, {'k', 4, 0, 1}, {'t', 0, 0}, {'t', 0, 1, 0, 7},
		{'t', 1, 1}, {'b', 0, 1, 0, 1, 0, 1, 6, 1}, {'w', 0, 1, 0, 1, 0, 1, 0, 0, 0, 0}, {'r', 0}, {'z'}, {'m', 0, 1}} {
		if _, err := Decode(b); err == nil {
			t.Errorf("accepted %v", b)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{'k', 1, 0, 0x1e})
	f.Add([]byte{'t', 0, 1, 0, 'a'})
	f.Add([]byte{'w', 0, 1, 0, 1, 0, 1, 0, 120, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := Decode(b)
		if err == nil {
			if !bytes.Equal(Encode(e), b) {
				t.Fatalf("decode/encode differ for %x", b)
			}
		}
	})
}

func FuzzCheckPC(f *testing.F) {
	f.Add([]byte{'i', 0, 0, 0, 0, 0, 0, 0, 1, 'k', 1, 0, 0x1e})
	f.Fuzz(func(t *testing.T, b []byte) {
		inj := &rec{desk: "Default", geoOK: true}
		var s [16]byte
		a := NewApplier(s, make([]byte, 32), RightInput, 100, 100, inj, nil)
		a.Apply(b, time.Now())
		if len(inj.calls) != 0 {
			t.Fatalf("an unauthenticated message was injected: %x", b)
		}
	})
}

// The key log is what the PC APPLIED: same keys, same order, same
// results; modifiers from applied keys; the PC's layout, never a browser key.
func TestTheKeyLogIsWhatThePCApplied(t *testing.T) {
	w := newWorld(t, RightInput|RightClipToPC)
	kl := NewKeyLog(nil, time.Now(), true)
	evs := []Event{key("ShiftLeft", true), key("KeyA", true), key("KeyA", false), key("ShiftLeft", false),
		{Kind: KindText, Units: []uint16{'h', 'i'}}, {Kind: KindKey, Flags: FlagDown, Scan: 0x6F},
		{Kind: KindButton, Gen: 9, X: 1, Y: 1, Button: BtnLeft, Down: true}, key("AltRight", true), key("KeyE", true),
		key("KeyE", false), key("AltRight", false), {Kind: KindClipPut, Units: []uint16{'s', 'e', 'c', 'r', 'e', 't'}}}
	var applied []string
	for _, e := range evs {
		now := time.Now()
		ch, msg := w.s.Seal(e)
		fwd, ev, seq, gr := w.gate.Check(ch, msg, now)
		if fwd == nil {
			continue // refused by ingest: never forwarded, never logged
		}
		_ = gr
		kl.Forwarded(seq, ev, now)
		before := len(w.inj.calls)
		_, s2, r, _ := w.app.Apply(fwd, now)
		if r == Pending {
			r = Applied // the clipboard helper's answer
		}
		kl.Answered(s2, r, w.inj.Layout(), 0, time.Now())
		applied = append(applied, w.inj.calls[before:]...)
	}
	var fromLog []string
	for _, l := range kl.Lines() {
		if l.Result != "applied" {
			continue
		}
		switch l.Kind {
		case "down", "up":
			k := Codes[l.Code]
			fromLog = append(fromLog, fmt.Sprintf("key %02x %v %v", k.Scan, k.Ext, l.Kind == "down"))
		case "text":
			fromLog = append(fromLog, fmt.Sprintf("text %d", len([]rune(l.Text))))
		case "button_down", "button_up":
			fromLog = append(fromLog, fmt.Sprintf("button %d %v", map[string]int{"left": 1}[l.Button], l.Kind == "button_down"))
		}
	}
	if strings.Join(fromLog, "|") != strings.Join(applied, "|") {
		t.Fatalf("key log:\n%v\nPC applied:\n%v", fromLog, applied)
	}
	ls := kl.Lines()
	// the click with a stale generation is in the log as what it was: refused
	var stale, clip, altgrE bool
	for _, l := range ls {
		if l.Kind == "button_down" && l.Result == "stale_generation" {
			stale = true
		}
		if l.Kind == "clipboard" && (l.Text != "" || l.Length != 6 || l.Dir != "to_pc") {
			t.Fatalf("clipboard line holds more than direction and length: %+v", l)
		}
		if l.Kind == "clipboard" {
			clip = true
		}
		if l.Code == "KeyE" && l.Kind == "down" && strings.Join(l.Mods, "+") == "altgr" && l.Layout == "EL 0408" {
			altgrE = true
		}
		if l.Code == "KeyA" && l.Kind == "down" && strings.Join(l.Mods, "+") != "shift" {
			t.Fatalf("KeyA with Shift held: mods %v", l.Mods)
		}
	}
	if !stale || !clip || !altgrE {
		t.Fatalf("stale %v clip %v altgr+E %v: %+v", stale, clip, altgrE, ls)
	}
	// the unlisted scan code was refused at ingest and is nowhere in the log
	for _, l := range ls {
		if l.Scan == "0x6f" {
			t.Fatal("a message ingest refused is in the key log")
		}
	}
}
