// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"fmt"
	"testing"
	"time"
)

// multi: the recording injector on a PC with two monitors side by side, whose
// virtual screen and monitor count a test can change.
type multi struct {
	*rec
	virt     Rect
	mon      int
	monAsked int // how often the monitor count was read
}

func (m *multi) Geometry() (Rect, Rect, bool) { return Rect{0, 0, 1920, 1080}, m.virt, m.geoOK }
func (m *multi) Monitors() int                { m.monAsked++; return m.mon }

type screenWorld struct {
	*world
	m *multi
}

var (
	twoWide     = Rect{0, 0, 3840, 1080}
	mainScreen  = Screen{Out: Rect{0, 0, 1920, 1080}, Main: true, Monitors: 2, Virt: twoWide}
	rightScreen = Screen{Out: Rect{1920, 0, 1920, 1080}, Monitors: 2, Virt: twoWide}
)

func newScreenWorld(t *testing.T) *screenWorld {
	w := newWorld(t, RightInput)
	m := &multi{rec: w.inj, virt: Rect{0, 0, 3840, 1080}, mon: 2}
	w.app = NewApplier(w.sess, w.key, RightInput, 1920, 1080, m, func() time.Time { return w.exp })
	return &screenWorld{w, m}
}

// at: where the last move landed, in desktop pixels.
func (w *screenWorld) at(t *testing.T) (int32, int32) {
	t.Helper()
	var nx, ny int32
	last := w.inj.calls[len(w.inj.calls)-1]
	if _, err := fmt.Sscanf(last, "move %d %d", &nx, &ny); err != nil {
		t.Fatalf("last call %q", last)
	}
	return Back(nx, ny, w.m.virt)
}

func TestTheOutputKindOnTheWire(t *testing.T) {
	for id := 1; id <= MaxOutputID; id++ {
		b := Encode(Event{Kind: KindOutput, Output: byte(id)})
		if len(b) != 2 || b[0] != 'o' || b[1] != byte(id) {
			t.Fatalf("id %d: % x", id, b)
		}
		e, err := Decode(b)
		if err != nil || e.Kind != KindOutput || e.Output != byte(id) {
			t.Fatalf("id %d: %+v %v", id, e, err)
		}
	}
	if Encode(Event{Kind: KindOutput}) != nil || Encode(Event{Kind: KindOutput, Output: 17}) != nil {
		t.Fatal("an id out of range was encoded")
	}
	for _, b := range [][]byte{{'o'}, {'o', 0}, {'o', 17}, {'o', 1, 0}} {
		if _, err := Decode(b); err == nil {
			t.Fatalf("% x decoded", b)
		}
	}
	if Channel(KindOutput) != ChanIn {
		t.Fatal("the request travels on the ordered channel")
	}
	if NoOutput != 22 || NoOutput.String() != "no_such_screen" || ScreenMoved != 23 || ScreenMoved.String() != "screens_changing" {
		t.Fatal("the results' numbers and words are the wire's")
	}
}

// A session in which the shown screen never changes maps every click by the
// injector's own word, as before a PC could show another screen: the monitor
// count is never read, what the capture says about the screens changes
// nothing, and a resolution change gives no stale answer on the current
// generation.
func TestASessionThatNeverChangesScreenMapsAsItAlwaysDid(t *testing.T) {
	w := newScreenWorld(t)
	w.app.SeeScreen(mainScreen) // the capture's list at the start, and any later one: not taken
	w.app.SeeScreen(Screen{Out: Rect{500, 500, 10, 10}, Monitors: 7, Virt: Rect{1, 2, 3, 4}})
	for _, p := range [][2]uint16{{0, 0}, {959, 539}, {1919, 1079}} {
		if _, r := w.send(Event{Kind: KindMove, Gen: 1, X: p[0], Y: p[1]}); r != Applied {
			t.Fatalf("%v: %s", p, r)
		}
		if x, y := w.at(t); x != int32(p[0]) || y != int32(p[1]) {
			t.Fatalf("%v landed at %d,%d", p, x, y)
		}
	}
	// a resolution change: Windows' virtual screen is another one, the picture has a new size
	w.m.virt = Rect{0, 0, 3200, 1080}
	if !w.app.Resize(1280, 720) {
		t.Fatal("no resize")
	}
	g := w.app.Gen()
	for _, e := range []Event{{Kind: KindMove, Gen: g, X: 10, Y: 10}, {Kind: KindButton, Gen: g, X: 10, Y: 10, Button: BtnLeft, Down: true}, {Kind: KindWheel, Gen: g, X: 10, Y: 10, DY: 120}} {
		if _, r := w.send(e); r != Applied {
			t.Fatalf("kind %c on the current generation right after a resolution change: %s", e.Kind, r)
		}
	}
	// a monitor comes and goes: nothing of it reaches the mapping
	w.m.mon = 1
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 20, Y: 20}); r != Applied {
		t.Fatalf("after the monitor count changed: %s", r)
	}
	if w.m.monAsked != 0 {
		t.Fatalf("the monitor count was read %d times in a session that never changed screen", w.m.monAsked)
	}
}

// Once the capture named the screen (here: the main one, after an unasked
// change), the same pixels land on the same places as by the injector's word.
func TestTheMainScreenNamedByTheCaptureMapsTheSame(t *testing.T) {
	old := newScreenWorld(t)
	now := newScreenWorld(t)
	now.app.SetScreen(mainScreen, 1920, 1080, time.Now())
	for _, p := range [][2]uint16{{0, 0}, {1, 1}, {959, 539}, {1919, 0}, {0, 1079}, {1919, 1079}, {1234, 777}} {
		if _, r := old.send(Event{Kind: KindMove, Gen: 1, X: p[0], Y: p[1]}); r != Applied {
			t.Fatalf("%v: %s", p, r)
		}
		if _, r := now.send(Event{Kind: KindMove, Gen: 2, X: p[0], Y: p[1]}); r != Applied {
			t.Fatalf("%v with the screen named: %s", p, r)
		}
		a, b := old.inj.calls[len(old.inj.calls)-1], now.inj.calls[len(now.inj.calls)-1]
		if a != b {
			t.Fatalf("%v: %q by the injector's word, %q with the screen named", p, a, b)
		}
	}
	if now.m.monAsked == 0 {
		t.Fatal("with a screen named the monitor count is read at every pointer event")
	}
}

// An asked change of screen: asked -> nothing positional is mapped -> the
// capture's first picture of it -> a new generation, mapped onto the new screen.
func TestAnAskedScreen(t *testing.T) {
	w := newScreenWorld(t)
	t0 := time.Now()
	if _, r := w.send(Event{Kind: KindButton, Gen: 1, X: 10, Y: 10, Button: BtnLeft, Down: true}); r != Applied {
		t.Fatalf("button: %s", r)
	}
	if g, r := w.send(Event{Kind: KindOutput, Output: 2}); g != Applied || r != Pending {
		t.Fatalf("the request: ingest %s, PC %s", g, r)
	}
	w.app.BeginSwitch(t0)
	if !w.app.Switching() || w.app.Gen() != 1 {
		t.Fatal("asked: the generation waits for the picture")
	}
	before := len(w.inj.calls)
	for _, e := range []Event{{Kind: KindMove, Gen: 1, X: 5, Y: 5}, {Kind: KindButton, Gen: 1, X: 5, Y: 5, Button: BtnLeft}, {Kind: KindWheel, Gen: 1, X: 5, Y: 5, DY: 120}} {
		if _, r := w.send(e); r != ScreenMoved {
			t.Fatalf("kind %c while the screen changes: %s", e.Kind, r)
		}
	}
	if len(w.inj.calls) != before {
		t.Fatal("something was injected while the screen changed")
	}
	// keys go on: they follow the focus, not the picture
	if _, r := w.send(key("KeyA", true)); r != Applied {
		t.Fatalf("a key while the screen changes: %s", r)
	}
	// a second request while the first is on its way
	if _, r := w.send(Event{Kind: KindOutput, Output: 1}); r != Busy {
		t.Fatalf("a second request: %s", r)
	}
	w.app.SetScreen(rightScreen, 1920, 1080, t0)
	if w.app.Switching() || w.app.Gen() != 2 {
		t.Fatalf("after the first picture: switching %v, generation %d", w.app.Switching(), w.app.Gen())
	}
	n := w.app.TakeNotes()
	if len(n) != 1 || byte(n[0].Result) != ReasonScreenSize {
		t.Fatalf("the held button: notes %+v", n)
	}
	if w.app.Held() != 1 {
		t.Fatal("the held key was let go")
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: 1, X: 5, Y: 5}); r != StaleGen {
		t.Fatalf("the old generation: %s", r)
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: 2, X: 100, Y: 200}); r != Applied {
		t.Fatalf("the new generation: %s", r)
	}
	if x, y := w.at(t); x != 2020 || y != 200 {
		t.Fatalf("the click landed at %d,%d, not on the right screen", x, y)
	}
	// every corner of the new screen lands on itself
	for _, p := range [][2]uint16{{0, 0}, {1919, 0}, {0, 1079}, {1919, 1079}} {
		w.send(Event{Kind: KindMove, Gen: 2, X: p[0], Y: p[1]})
		if x, y := w.at(t); x != 1920+int32(p[0]) || y != int32(p[1]) {
			t.Fatalf("%v landed at %d,%d", p, x, y)
		}
	}
}

// Right after a change of screen the next one is refused, then taken.
func TestTheGapBetweenTwoChanges(t *testing.T) {
	w := newScreenWorld(t)
	t0 := time.Now()
	ask := func(at time.Time) Result {
		ch, msg := w.s.Seal(Event{Kind: KindOutput, Output: 2})
		fwd, _, _, gr := w.gate.Check(ch, msg, at)
		if fwd == nil {
			return gr
		}
		_, _, r, _ := w.app.Apply(fwd, at)
		return r
	}
	if r := ask(t0); r != Pending {
		t.Fatalf("first: %s", r)
	}
	w.app.BeginSwitch(t0)
	w.app.SetScreen(rightScreen, 1920, 1080, t0.Add(300*time.Millisecond))
	if r := ask(t0.Add(time.Second)); r != Busy {
		t.Fatalf("0.7 s after the first picture: %s", r)
	}
	// after the gap the next one is taken: flipping between two screens works
	if r := ask(t0.Add(2400 * time.Millisecond)); r != Pending {
		t.Fatalf("2.1 s after the first picture: %s", r)
	}
	// the cap of the kind: three at once, then one per three seconds
	if r := ask(t0.Add(2500 * time.Millisecond)); r != RateCapped {
		t.Fatalf("the fourth within three seconds: %s", r)
	}
	if r := ask(t0.Add(5600 * time.Millisecond)); r != Pending {
		t.Fatalf("three seconds later: %s", r)
	}
}

// One number for ingest's gate and the PC's applier (both ask this limiter).
func TestTheCapOfTheKindIsTheSameOnBothSides(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	e := Event{Kind: KindOutput, Output: 1}
	if !l.Allow(e, now) || !l.Allow(e, now) || !l.Allow(e, now) || l.Allow(e, now) {
		t.Fatal("three at once, not four")
	}
	if l.Allow(e, now.Add(2900*time.Millisecond)) || !l.Allow(e, now.Add(3100*time.Millisecond)) {
		t.Fatal("one per three seconds")
	}
	w := newWorld(t, RightInput)
	n := 0
	for i := 0; i < 5; i++ {
		ch, msg := w.s.Seal(e)
		if fwd, _, _, _ := w.gate.Check(ch, msg, now); fwd != nil {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("the gate passed %d of 5 at once", n)
	}
}

// A click in flight while a monitor goes away: the rectangle the applier holds
// would now mean another screen. Windows' own count and virtual screen are
// read at every click and compared with what the capture counted; when they
// differ, the click is stale.
func TestAClickInFlightWhileAMonitorGoesAway(t *testing.T) {
	w := newScreenWorld(t)
	w.app.BeginSwitch(time.Now())
	w.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	g := w.app.Gen()
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != Applied {
		t.Fatalf("before: %s", r)
	}
	w.m.mon, w.m.virt = 1, Rect{0, 0, 1920, 1080} // a monitor is gone; the other is at (0,0) now, the same size
	before := len(w.inj.calls)
	if _, r := w.send(Event{Kind: KindButton, Gen: g, X: 5, Y: 5, Button: BtnLeft, Down: true}); r != ScreenMoved {
		t.Fatalf("a click after the monitor went: %s", r)
	}
	if len(w.inj.calls) != before {
		t.Fatal("it was injected")
	}
	// the capture caught up: the picture is of the screen that is left
	one := Rect{0, 0, 1920, 1080}
	w.app.SetScreen(Screen{Out: one, Main: true, Monitors: 1, Virt: one}, 1920, 1080, time.Now())
	g = w.app.Gen()
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != Applied {
		t.Fatalf("after the hand-over: %s", r)
	}
	// only the virtual screen changed (a monitor added beside the shown one)
	w.m.virt, w.m.mon = Rect{0, 0, 4480, 1080}, 2
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != ScreenMoved {
		t.Fatalf("another virtual screen: %s", r)
	}
	w.app.SeeScreen(Screen{Out: one, Main: true, Monitors: 2, Virt: Rect{0, 0, 4480, 1080}})
	if w.app.Gen() != g {
		t.Fatal("seeing the screens again moved the generation")
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != Applied {
		t.Fatalf("after the capture said the screens again: %s", r)
	}
}

// Nothing about that check is remembered. A monitor count that differs for a
// moment (a monitor's re-handshake, a wake) and is back before the capture
// even looked: clicks are refused while it differs and work again by
// themselves, with no word from the capture. The same for a geometry that
// could not be read once.
func TestTheScreenCheckHealsByItself(t *testing.T) {
	w := newScreenWorld(t)
	w.m.mon = 3 // Windows counts differently at the very moment the screen is said
	w.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	g := w.app.Gen()
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != ScreenMoved {
		t.Fatalf("while the counts differ: %s", r)
	}
	w.m.mon = 2
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != Applied {
		t.Fatalf("the counts agree again and the click is still refused: %s", r)
	}
	w.m.geoOK = false
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 5, Y: 5}); r != NotDPIAware {
		t.Fatalf("geometry not readable: %s", r)
	}
	w.m.geoOK = true
	if _, r := w.send(Event{Kind: KindMove, Gen: g, X: 6, Y: 6}); r != Applied {
		t.Fatalf("readable again: %s", r)
	}
	// the same at the moment the screen is said
	w2 := newScreenWorld(t)
	w2.m.geoOK = false
	w2.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	w2.m.geoOK = true
	if _, r := w2.send(Event{Kind: KindMove, Gen: w2.app.Gen(), X: 5, Y: 5}); r != Applied {
		t.Fatalf("a geometry that failed once when the screen was said: %s", r)
	}
}

// An asked change whose first picture never comes is given up: the caller is
// told after SwitchWait, another screen can be asked for again, and the
// pointer is mapped again as soon as the capture says which screen is shown.
func TestAnAskedScreenThatNeverComesIsGivenUp(t *testing.T) {
	w := newScreenWorld(t)
	t0 := time.Now()
	w.app.BeginSwitch(t0)
	if w.app.SwitchOverdue(t0.Add(SwitchWait - time.Second)) {
		t.Fatal("overdue too early")
	}
	late := t0.Add(SwitchWait + time.Second)
	if !w.app.SwitchOverdue(late) {
		t.Fatal("never overdue")
	}
	w.app.GiveUpSwitch(late)
	if w.app.Switching() || w.app.SwitchOverdue(late.Add(time.Hour)) {
		t.Fatal("still switching")
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 5, Y: 5}); r != ScreenMoved {
		t.Fatalf("no screen was said yet: %s", r)
	}
	w.app.SetScreen(mainScreen, 1920, 1080, late)
	if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 5, Y: 5}); r != Applied {
		t.Fatalf("after the capture said the main screen: %s", r)
	}
}

// A resize of the shown screen keeps its place and takes the new size.
func TestAResizeOfTheShownScreen(t *testing.T) {
	w := newScreenWorld(t)
	w.app.BeginSwitch(time.Now())
	w.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	w.app.Resize(1280, 720)
	if _, r := w.send(Event{Kind: KindMove, Gen: 3, X: 1279, Y: 719}); r != Applied {
		t.Fatalf("%s", r)
	}
	if x, y := w.at(t); x != 1920+1279 || y != 719 {
		t.Fatalf("landed at %d,%d", x, y)
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: 3, X: 1300, Y: 10}); r != OutOfPicture {
		t.Fatalf("past the new width: %s", r)
	}
}

// Windows draws its sign-in, lock and consent screens on the main screen. With
// another screen in the picture nothing is typed or clicked there (the click
// would end the hold for a prompt nobody is looking at); Ctrl+Alt+Del and the
// way back to the main screen stay.
func TestASecureDesktopWhileAnotherScreenIsShown(t *testing.T) {
	w := newScreenWorld(t)
	w.app.AllowSecureDesktops("Winlogon")
	t0 := time.Now()
	w.app.Begin(t0)
	w.app.BeginSwitch(t0)
	w.app.SetScreen(rightScreen, 1920, 1080, t0)
	w.inj.desk = "Winlogon"
	send := func(e Event, at time.Time) Result {
		ch, msg := w.s.Seal(e)
		fwd, _, _, gr := w.gate.Check(ch, msg, at)
		if fwd == nil {
			return gr
		}
		_, _, r, _ := w.app.Apply(fwd, at)
		return r
	}
	// the desktop change is seen here (the settle starts); everything below comes well after it
	if r := send(key("KeyA", true), t0.Add(3*time.Second)); r != SecureDesktop {
		t.Fatalf("a key: %s", r)
	}
	late := t0.Add(3*time.Second + SecureSettle + time.Second)
	if w.app.Settling(late) {
		t.Fatal("still settling")
	}
	g := w.app.Gen() // the desktop change moved it
	for _, e := range []Event{
		{Kind: KindButton, Gen: g, X: 5, Y: 5, Button: BtnLeft, Down: true},
		{Kind: KindWheel, Gen: g, X: 5, Y: 5, DY: 120},
		{Kind: KindMove, Gen: g, X: 5, Y: 5},
		{Kind: KindText, Units: []uint16{'x'}},
	} {
		if r := send(e, late); r != SecureDesktop {
			t.Fatalf("kind %c on the secure desktop with screen 2 shown: %s", e.Kind, r)
		}
	}
	if !w.app.HiddenSecure("Winlogon") || w.app.HiddenSecure("Default") {
		t.Fatal("HiddenSecure")
	}
	if w.app.WaitsForClick() == false {
		t.Fatal("the hold ended without a click anybody could aim")
	}
	if r := send(Event{Kind: KindSAS}, late); r != Pending {
		t.Fatalf("Ctrl+Alt+Del: %s", r)
	}
	if r := send(Event{Kind: KindOutput, Output: 1}, late); r != Pending {
		t.Fatalf("the way back to the main screen: %s", r)
	}
	w.app.BeginSwitch(late)
	w.app.SetScreen(mainScreen, 1920, 1080, late)
	g = w.app.Gen()
	if r := send(key("KeyA", true), late); r != SecureDesktop {
		t.Fatalf("a key before the click, main screen shown: %s", r) // the hold: keys wait for a click
	}
	if r := send(Event{Kind: KindButton, Gen: g, X: 5, Y: 5, Button: BtnLeft, Down: true}, late); r != Applied {
		t.Fatalf("the click on the main screen: %s", r)
	}
	if r := send(key("KeyB", true), late); r != Applied {
		t.Fatalf("a key after the click: %s", r)
	}
}

// A request inside the settle time after a change of the input desktop starts
// the settle again; it never shortens a hold.
func TestAChangeOfScreenDuringTheSettle(t *testing.T) {
	w := newScreenWorld(t)
	w.app.AllowSecureDesktops("Winlogon")
	t0 := time.Now()
	w.app.Begin(t0)
	w.inj.desk = "Winlogon"
	w.app.Tick(t0)
	if !w.app.Settling(t0.Add(SecureSettle / 2)) {
		t.Fatal("no settle after the desktop changed")
	}
	half := t0.Add(SecureSettle / 2)
	w.app.BeginSwitch(half)
	if !w.app.Settling(t0.Add(SecureSettle + SecureSettle/4)) {
		t.Fatal("the settle was not started again by the request")
	}
	if !w.app.WaitsForClick() {
		t.Fatal("the hold's click is gone")
	}
}

// A click refused because the screens are not settled is said as that, never as a stale
// generation: the generation it names is the current one, and an old one is still stale.
func TestScreenMovedIsNotAStaleGeneration(t *testing.T) {
	w := newScreenWorld(t)
	w.app.BeginSwitch(time.Now())
	if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen(), X: 5, Y: 5}); r != ScreenMoved {
		t.Fatalf("the current generation while a screen is on its way: %s", r)
	}
	if _, r := w.send(Event{Kind: KindMove, Gen: w.app.Gen() + 7, X: 5, Y: 5}); r != StaleGen {
		t.Fatalf("another generation: %s", r)
	}
	w.app.SetScreen(rightScreen, 1920, 1080, time.Now())
	w.m.mon = 1
	if _, r := w.send(Event{Kind: KindWheel, Gen: w.app.Gen(), X: 5, Y: 5, DY: 120}); r != ScreenMoved {
		t.Fatalf("Windows counts another number of monitors: %s", r)
	}
	// a session that never changed screen never answers it
	old := newScreenWorld(t)
	old.m.mon, old.m.virt = 5, Rect{9, 9, 99, 99}
	if _, r := old.send(Event{Kind: KindMove, Gen: 1, X: 5, Y: 5}); r == ScreenMoved {
		t.Fatal("a session that never changed screen answered screens_changing")
	}
}
