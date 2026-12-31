// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// winSim types what Windows would: a letter is a capital under Shift and a
// shortcut under Ctrl, Alt or the Windows key, whoever holds them.
type winSim struct {
	input string // the input desktop
	down  map[Key]bool
	mouse map[byte]bool
	x     int32
	out   []string
	bad   []string // things no keyboard does: a key-up of a key that is up
}

func (w *winSim) Desktop() string { return w.input }
func (w *winSim) Approve(d string) error {
	if d != w.input {
		return ErrDesktopChanged
	}
	return nil
}
func (w *winSim) holds(is func(Key) bool) bool {
	for k := range w.down {
		if is(k) {
			return true
		}
	}
	return false
}
func (w *winSim) Key(scan uint16, ext, down bool) error {
	k := Key{scan, ext}
	if !down {
		if !w.down[k] {
			w.bad = append(w.bad, allowed[k]+" up twice")
		}
		delete(w.down, k)
		return nil
	}
	w.down[k] = true
	if isModifier(k) {
		return nil
	}
	n := strings.ToLower(strings.TrimPrefix(allowed[k], "Key"))
	switch {
	case w.holds(isCommand):
		n = "<" + n + ">"
	case w.holds(isShift):
		n = strings.ToUpper(n)
	}
	w.out = append(w.out, n)
	return nil
}
func (w *winSim) Text(u []uint16) error { w.out = append(w.out, Event{Units: u}.Text()); return nil }
func (w *winSim) Move(x, _ int32) error { w.x = x; return nil }
func (w *winSim) Button(b byte, down, move bool, x, _ int32) error {
	if move {
		w.x = x
	}
	if down {
		w.mouse[b] = true
		w.out = append(w.out, "[press]")
	} else {
		if !w.mouse[b] {
			w.bad = append(w.bad, "button up twice")
		}
		delete(w.mouse, b)
		w.out = append(w.out, "[let go]")
	}
	return nil
}
func (w *winSim) Wheel(_, _ int16, x, _ int32) error {
	w.x = x
	w.out = append(w.out, "[wheel]")
	return nil
}
func (w *winSim) Geometry() (Rect, Rect, bool) {
	r := Rect{0, 0, 1920, 1080}
	return r, r, true
}
func (w *winSim) Layout() uint16 { return 0x0409 }
func (w *winSim) typed() string  { return strings.Join(w.out, "") }

// two is a PC with several people; now is its clock.
type room struct {
	t   *testing.T
	win *winSim
	now time.Time
	all []*guy
}

type guy struct {
	r    *room
	app  *Applier
	s    *Sealer
	got  map[uint64]Result // the answer to each message, by its number
	last uint64
}

const member, guest = RightInput | RightClipToPC | RightClipFromPC, RightInput | RightGuest
const guestFiles, guestWatch = member | RightGuest, byte(RightGuest)

func newRoom(t *testing.T, rights ...byte) *room {
	r := &room{t: t, win: &winSim{input: "Default", down: map[Key]bool{}, mouse: map[byte]bool{}}, now: time.Unix(1_800_000_000, 0)}
	for _, x := range rights {
		r.come(x)
	}
	return r
}

func (r *room) come(rights byte) *guy {
	n := byte(len(r.all) + 1)
	session, key := [16]byte{n}, []byte(strings.Repeat(string(rune('a'+n)), 32))
	g := &guy{r: r, s: NewSealer(session, key), got: map[uint64]Result{}}
	expiry := func() time.Time { return r.now.Add(time.Hour) }
	if len(r.all) == 0 {
		g.app = NewApplier(session, key, rights, 1920, 1080, r.win, expiry)
		g.app.AllowSecureDesktops("Winlogon")
		g.app.Begin(r.now)
	} else {
		g.app = r.all[0].app.Join(session, key, rights, expiry, r.now)
	}
	r.all = append(r.all, g)
	return g
}

// settle answers what waited, as the input loop does after each message and every 20 ms.
func (r *room) settle() {
	for more := true; more; {
		more = false
		for _, g := range r.all {
			for {
				if _, ready := g.app.Waiting(r.now); !ready {
					break
				}
				seq, res, _ := g.app.TakeWaiting(r.now)
				if res == Waits {
					r.t.Fatal("an answer is Waits")
				}
				g.got[seq], more = res, true
			}
		}
	}
}

// pass lets time go by, 20 ms at a time.
func (r *room) pass(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		step := min(20*time.Millisecond, end.Sub(r.now))
		sec := r.now.Unix()
		r.now = r.now.Add(step)
		if r.now.Unix() != sec {
			for _, g := range r.all {
				g.app.Tick(r.now)
			}
		}
		r.settle()
	}
}

func (g *guy) send(e Event) Result {
	ch, msg := g.s.Seal(e)
	c, err := CheckIngest(IngestKey(g.s.key), g.s.session, ch, msg)
	if err != nil {
		g.r.t.Fatal(err)
	}
	_, seq, res, _ := g.app.Apply(c.Forward(), g.r.now)
	g.last = seq
	if res != Waits && e.Kind != KindMove {
		g.got[seq] = res
	}
	g.r.settle()
	return res
}
func (g *guy) down(c string) Result { return g.send(key(c, true)) }
func (g *guy) up(c string) Result   { return g.send(key(c, false)) }
func (g *guy) tap(c string) Result  { r := g.down(c); g.up(c); return r }
func (g *guy) button(down bool, x int) Result {
	return g.send(Event{Kind: KindButton, Gen: g.app.Gen(), X: uint16(x), Y: 10, Button: BtnLeft, Down: down})
}
func (g *guy) move(x int) Result {
	return g.send(Event{Kind: KindMove, Gen: g.app.Gen(), X: uint16(x), Y: 10})
}
func (g *guy) wheel() Result {
	return g.send(Event{Kind: KindWheel, Gen: g.app.Gen(), X: 10, Y: 10, DY: 120})
}

func (r *room) want(what string, got, want any) {
	r.t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		r.t.Fatalf("%s: got %v, want %v (typed %q)", what, got, want, r.win.typed())
	}
}

// quiet: at the end nothing is down on the PC and nothing came up twice.
func (r *room) quiet() {
	r.t.Helper()
	if len(r.win.down)+len(r.win.mouse) != 0 || len(r.win.bad) != 0 {
		r.t.Fatalf("still down: %v %v; %v", r.win.down, r.win.mouse, r.win.bad)
	}
}

func at(x int) int32 {
	r := Rect{0, 0, 1920, 1080}
	nx, _, _ := Absolute(uint16(x), 10, 1920, 1080, r, r)
	return nx
}

// Letters under somebody else's Shift.
func TestSeatsLettersWaitForAnothersShift(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	letters := []string{}
	for i := 0; i < 200; i++ {
		letters = append(letters, string(rune('A'+i%26)))
	}
	want, i := "", 0
	for ms := 0; i < 200; ms += 10 {
		switch ms % 300 {
		case 0:
			if ms/300 < 10 {
				r.want("Shift", a.down("ShiftLeft"), Applied)
			}
		case 100:
			if ms/300 < 10 {
				r.want("Shift up", a.up("ShiftLeft"), Applied)
			}
		}
		if ms%40 == 0 { // 25 letters a second: 50 messages, under the cap of 60
			b.tap("Key" + letters[i])
			want += strings.ToLower(letters[i])
			i++
		}
		r.pass(10 * time.Millisecond)
	}
	r.pass(time.Second)
	r.want("the letters", r.win.typed(), want)
	r.quiet()
	for seq, res := range b.got {
		if res != Applied {
			t.Fatalf("message %d: %s", seq, res)
		}
	}
	if len(b.got) != 400 {
		t.Fatalf("%d answers to 400 messages", len(b.got))
	}
}

func TestSeatsAClickUnderAnothersShiftIsBusyAndNeverComesLater(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	r.want("x", b.down("KeyX"), Applied)
	a.down("ShiftLeft")
	r.want("the click", b.button(true, 50), Busy)
	r.want("its release", b.button(false, 50), Busy)
	r.want("the wheel", b.wheel(), Busy)
	r.want("the key-up of a held key", b.up("KeyX"), Applied)
	r.want("x is up on the PC", r.win.down[Key{Codes["KeyX"].Scan, false}], false)
	a.up("ShiftLeft")
	r.pass(2 * time.Second)
	r.want("what the PC saw", r.win.typed(), "x")
	r.want("the next click", b.button(true, 50), Applied)
	b.button(false, 50)
	r.quiet()
}

// 3, 10: after KeyWait busy; and what was meant with Ctrl never arrives without it.
func TestSeatsARefusedModifierTakesWhatFollowsWithIt(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	a.down("ShiftLeft")
	b.down("ControlLeft")
	n := b.last
	b.down("KeyW")
	r.pass(KeyWait - 20*time.Millisecond)
	if _, is := b.got[n]; is {
		t.Fatal("answered before KeyWait")
	}
	r.pass(40 * time.Millisecond)
	r.want("Ctrl after KeyWait", b.got[n], Busy)
	a.up("ShiftLeft")
	r.want("W again, with Ctrl still down at their end", b.down("KeyW"), Busy)
	r.want("text", b.send(Event{Kind: KindText, Units: []uint16{'w'}}), Busy)
	b.up("KeyW")
	r.want("Ctrl held on (a repeat)", b.send(Event{Kind: KindKey, Flags: FlagDown | FlagRepeat, Scan: scanCtrl}), Busy)
	b.up("ControlLeft")
	r.want("nothing arrived", r.win.typed(), "")
	r.want("w", b.tap("KeyW"), Applied)
	b.down("ControlLeft")
	b.tap("KeyW")
	b.up("ControlLeft")
	r.want("then", r.win.typed(), "w<w>")
	r.quiet()
}

// 2: a key-up that passes the waiting ones takes nothing of theirs away and turns none into a replay.
func TestSeatsAKeyUpPassesWhatWaits(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	b.down("KeyA")
	a.down("ShiftLeft")
	b.send(Event{Kind: KindKey, Flags: FlagDown | FlagRepeat, Scan: Codes["KeyA"].Scan})
	repeat := b.last
	b.down("KeyB")
	waits := b.last
	r.want("the oldest that waits", b.app.OldestWaiting(), repeat)
	r.want("A up", b.up("KeyA"), Applied)
	b.up("KeyB")
	r.want("the repeat never presses it again", b.got[repeat], Busy)
	a.up("ShiftLeft")
	r.want("B", b.got[waits], Applied)
	r.want("typed", r.win.typed(), "ab")
	r.want("nothing waits", b.app.OldestWaiting(), 0)
	r.quiet()
}

// A member types, a guest gets no focus.
func TestSeatsAGuestTakesNoFocusFromAMemberWhoWorks(t *testing.T) {
	r := newRoom(t, member, guest)
	m, g := r.all[0], r.all[1]
	for i := 0; i < 10; i++ {
		r.want("the member's letter", m.tap("KeyM"), Applied)
		r.pass(150 * time.Millisecond)
		r.want("click", g.button(true, 5), Busy)
		g.button(false, 5)
		r.want("wheel", g.wheel(), Busy)
		r.want("move", g.move(7), Busy)
		r.want("Alt", g.down("AltLeft"), Busy)
		r.want("Tab under it", g.tap("Tab"), Busy)
		g.up("AltLeft")
		r.want("AltGr", g.tap("AltRight"), Busy)
		r.want("the Windows key", g.tap("MetaLeft"), Busy)
		r.want("the guest's letter", g.tap("KeyG"), Applied)
		g.down("ShiftLeft")
		r.want("a capital", g.tap("KeyG"), Applied)
		g.up("ShiftLeft")
		r.pass(150 * time.Millisecond)
	}
	r.want("typed", r.win.typed(), strings.Repeat("mgG", 10))
	r.pass(690 * time.Millisecond) // 990 ms since the member's last key
	r.want("just before", g.button(true, 5), Busy)
	r.pass(40 * time.Millisecond)
	r.want("after a second of quiet", g.button(true, 5), Applied)
	g.button(false, 5)
	r.want("Alt+Tab too", g.down("AltLeft"), Applied)
	r.want("Tab", g.tap("Tab"), Applied)
	g.up("AltLeft")
	r.quiet()
}

// 7: a member need not wait for a guest, and the rest of the guest's shortcut does not arrive as letters.
func TestSeatsAMemberFreesWhatAGuestHolds(t *testing.T) {
	r := newRoom(t, member, guest)
	m, g := r.all[0], r.all[1]
	g.down("ControlLeft")
	g.button(true, 5)
	r.want("the member's key", m.tap("KeyA"), Applied)
	r.want("as a letter", r.win.typed(), "[press][let go]a")
	r.want("the guest holds", g.app.Held(), 0)
	notes := g.app.TakeNotes()
	if len(notes) != 1 || ReasonWord(byte(notes[0].Result)) != "other_person" {
		t.Fatalf("the guest's log: %v", notes)
	}
	r.pass(2 * time.Second)
	r.want("W, with the guest's Ctrl still down at their end", g.down("KeyW"), Busy)
	g.up("KeyW")
	r.want("their button-up", g.button(false, 5), Applied)
	r.want("their Ctrl-up", g.up("ControlLeft"), Applied)
	r.want("w", g.tap("KeyW"), Applied)
	r.want("typed", r.win.typed(), "[press][let go]aw")
	r.quiet()
}

// A drag stays with who drags.
func TestSeatsADragIsItsOwners(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	a.button(true, 100)
	for x := 110; x < 200; x += 10 {
		r.want("A moves", a.move(x), Applied)
		r.pass(400 * time.Millisecond) // longer than the pointer belongs to anybody
		r.want("B moves", b.move(900), Busy)
		r.want("the pointer", r.win.x, at(x))
	}
	r.want("A lets go", a.button(false, 200), Applied)
	r.want("where A is", r.win.x, at(200))
	r.want("B just after", b.move(900), Busy)
	r.pass(PointerOwn)
	r.want("B later", b.move(900), Applied)
	r.want("B's click carries its own place", b.button(true, 901), Applied)
	b.button(false, 901)
	r.want("A's click too, at once", a.button(true, 50), Applied)
	r.want("there", r.win.x, at(50))
	a.button(false, 50)
	r.quiet()
}

// 13: a dead line that holds Ctrl.
func TestSeatsADeadHolderIsFreedWhenSomebodyWaits(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	a.down("ControlLeft")
	start := r.now
	for b.tap("KeyB"); r.win.typed() == ""; b.tap("KeyB") {
		if r.now.Sub(start) > DeadHolder {
			t.Fatal("not free after 5 s")
		}
		r.pass(400 * time.Millisecond)
	}
	if d := r.now.Sub(start); d < DeadHolder-KeyWait-20*time.Millisecond {
		t.Fatalf("free after only %s", d)
	}
	r.want("as a letter", r.win.out[0], "b")
	r.quiet()

	// a holder who still says something keeps it
	r = newRoom(t, member, member)
	a, b = r.all[0], r.all[1]
	a.down("ControlLeft")
	for i := 0; i < 20; i++ {
		r.pass(500 * time.Millisecond)
		a.move(10 + i)
		b.tap("KeyB")
	}
	r.want("typed", r.win.typed(), "")
}

func TestSeatsWithoutAnybodyWaitingAKeyStaysThirtySeconds(t *testing.T) {
	for _, people := range [][]byte{{member}, {member, member}} {
		r := newRoom(t, people...)
		r.all[0].down("ControlLeft")
		r.pass(29 * time.Second)
		r.want("after 29 s", len(r.win.down), 1)
		r.pass(3 * time.Second)
		r.want("after 32 s", len(r.win.down), 0)
	}
}

// 12: also alone.
func TestSeatsAButtonNobodySpeaksForIsLetGo(t *testing.T) {
	r := newRoom(t, member)
	a := r.all[0]
	a.button(true, 5)
	for i := 0; i < 4; i++ { // a long drag goes on
		r.pass(20 * time.Second)
		a.move(6 + i)
	}
	r.want("after 80 s of a drag", len(r.win.mouse), 1)
	r.pass(29 * time.Second)
	r.want("29 s without a word", len(r.win.mouse), 1)
	r.pass(3 * time.Second)
	r.quiet()
	if n := a.app.TakeNotes(); len(n) != 1 || ReasonWord(byte(n[0].Result)) != "held_30s" {
		t.Fatalf("the log: %v", n)
	}
}

// 11: the same key of two people.
func TestSeatsAKeyComesUpWithTheLastWhoHoldsIt(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	space := Codes["Space"]
	a.down("Space")
	b.down("Space")
	r.want("A up", a.up("Space"), Applied)
	r.want("still down", r.win.down[space], true)
	b.app.ReleaseFor(ReasonServerRelease)
	r.want("the last one is let go", r.win.down[space], false)
	a.down("Space")
	b.up("Space") // B holds nothing: A's key stays
	r.want("somebody else's key-up", r.win.down[space], true)
	a.up("Space")
	r.quiet()
}

// 14, 15, and coming in at a bad moment.
func TestSeatsTheSecureScreenAsksEachForTheirOwnClick(t *testing.T) {
	r := newRoom(t, member, member, guest)
	a, b, g := r.all[0], r.all[1], r.all[2]
	a.down("KeyA")
	b.down("KeyB")
	r.win.input = "Winlogon"
	r.pass(1100 * time.Millisecond)
	r.want("everything is up", len(r.win.down), 0)
	r.pass(time.Second)
	r.want("A types before a click", a.tap("KeyA"), SecureDesktop)
	r.want("A clicks", a.button(true, 5), Applied)
	a.button(false, 5)
	r.want("A types", a.tap("KeyA"), Applied)
	r.want("B did not click", b.tap("KeyB"), SecureDesktop)
	r.want("B's word", b.app.HoldWord(r.now), HoldClick)
	r.want("the guest's word", g.app.HoldWord(r.now), HoldClick)
	r.want("the guest's click while a member works", g.button(true, 5), Busy)
	g.button(false, 5)
	r.pass(MemberStill)
	r.want("the guest types before their click", g.tap("KeyG"), SecureDesktop)
	r.want("the guest's click", g.button(true, 5), Applied)
	g.button(false, 5)
	r.want("the guest types", g.tap("KeyG"), Applied)
	r.want("B still did not click", b.tap("KeyB"), SecureDesktop)
	r.pass(PointerOwn)

	c := r.come(member) // comes in during the prompt, and the first person has gone
	a.app.Leave()
	r.all = r.all[1:]
	r.want("C before a click", c.tap("KeyC"), SecureDesktop)
	r.want("C clicks", c.button(true, 5), Applied)
	c.button(false, 5)
	r.want("C types", c.tap("KeyC"), Applied)
	r.want("B still did not click", b.tap("KeyB"), SecureDesktop)

	r.win.input = "Default"
	r.pass(2100 * time.Millisecond)
	for i, x := range []*guy{b, c, g} {
		r.want(fmt.Sprint("back on the desktop, before a click ", i), x.tap("KeyX"), SecureDesktop)
		r.want("click", x.button(true, 5), Applied)
		x.button(false, 5)
		r.want("type", x.tap("KeyX"), Applied)
		r.pass(1100 * time.Millisecond)
	}
	r.quiet()
}

func TestSeatsWhoeverComesWhileCtrlIsHeldIsTold(t *testing.T) {
	for _, gone := range []bool{false, true} {
		r := newRoom(t, member, member)
		a, b := r.all[0], r.all[1]
		if gone {
			a.app.Leave()
			r.all = r.all[1:]
		}
		b.down("ControlLeft")
		c := r.come(member)
		r.want("held", c.app.OthersHold(), true)
		r.want("not for the holder", b.app.OthersHold(), false)
		r.want("it stays down", r.win.down[Key{scanCtrl, false}], true)
		b.up("ControlLeft")
		r.want("held", c.app.OthersHold(), false)
	}
}

// 14: one ends, the others go on.
func TestSeatsWhoLeavesTakesOnlyTheirOwnKeysAlong(t *testing.T) {
	for how, end := range map[string]func(*Applier){"leaves": (*Applier).Leave, "is closed": (*Applier).Stop,
		"is let go": func(a *Applier) { a.ReleaseFor(ReasonServerRelease) }} {
		r := newRoom(t, member, member)
		a, b := r.all[0], r.all[1]
		b.down("KeyB")
		a.down("ShiftLeft")
		b.down("KeyC")
		n := b.last
		end(a.app)
		r.settle()
		r.want(how+": what waited goes in", b.got[n], Applied)
		r.want(how+": typed", r.win.typed(), "bc")
		r.want(how+": B's keys", len(r.win.down), 2)
		want := Stopped
		if how == "is let go" {
			want = Applied
		}
		r.want(how+": A again", a.down("KeyA"), want)
	}
}

// A guest's limits at the applier.
func TestSeatsWhatAGuestMayNotDo(t *testing.T) {
	put, get := Event{Kind: KindClipPut, Units: []uint16{0x61}}, Event{Kind: KindClipGet}
	r := newRoom(t, guest)
	g := r.all[0] // also alone
	for _, e := range []Event{put, get} {
		r.want("without the words: "+string(e.Kind), g.send(e), NoRight)
	}
	r.want("a key", g.tap("KeyG"), Applied)
	r = newRoom(t, guestFiles)
	g = r.all[0]
	r.want("put", g.send(put), Pending)
	r.want("get", g.send(get), Pending)
}

// Whoever was given the mouse and keyboard signs in, answers a prompt and
// presses Ctrl+Alt+Del like a member, after the same wait and the same click.
func TestAGuestWithControlTypesOnTheSecureDesktop(t *testing.T) {
	r := newRoom(t, guest)
	g := r.all[0]
	r.win.input = "Winlogon"
	r.want("the first key finds the change", g.tap("KeyG"), SecureDesktop)
	r.want("a click in the settle", g.button(true, 5), SecureDesktop)
	g.button(false, 5)
	r.pass(2 * time.Second)
	r.want("its word", g.app.HoldWord(r.now), HoldClick)
	r.want("a key before the click", g.tap("KeyG"), SecureDesktop)
	r.want("a click", g.button(true, 5), Applied)
	g.button(false, 5)
	r.want("a key", g.tap("KeyG"), Applied)
	r.want("a text", g.send(Event{Kind: KindText, Units: []uint16{'p'}}), Applied)
	r.want("what the PC saw", r.win.typed(), "[press][let go]gp")
	r.want("it is counted", g.app.SecureApplied > 0, true)
	r.win.input = "Screen-saver"
	r.pass(2 * time.Second)
	r.want("a desktop that is not named", g.button(true, 5), SecureDesktop)
	r.quiet()
}

func TestAGuestSendsCtrlAltDel(t *testing.T) {
	r := newRoom(t, guest)
	r.want("alone", r.all[0].send(Event{Kind: KindSAS}), Pending)
	r = newRoom(t, member, guest)
	m, g := r.all[0], r.all[1]
	m.tap("KeyM")
	r.want("while a member works", g.send(Event{Kind: KindSAS}), Busy)
	r.pass(6 * time.Second) // the guest's own cap too
	r.want("then", g.send(Event{Kind: KindSAS}), Pending)
	r.want("once in five seconds, for all", m.send(Event{Kind: KindSAS}), Busy)
}

// "Lock the PC" is a member's with input, whoever else is in, and no guest's, on whatever desktop.
func TestAGuestNeverLocksThePC(t *testing.T) {
	lock := Event{Kind: KindLock}
	for _, rights := range [][]byte{{guest}, {guestFiles}, {member, guest}, {member, guestFiles}, {guest, guest}} {
		r := newRoom(t, rights...)
		g := r.all[len(rights)-1]
		for _, d := range []string{"Default", "Winlogon"} {
			r.win.input = d
			r.pass(6 * time.Second)
			r.want(fmt.Sprint(rights, " on ", d), g.send(lock), NoRight)
		}
	}
	r := newRoom(t, member, guest, 0)
	r.all[1].tap("KeyG")
	r.want("a member, while a guest types", r.all[0].send(lock), Pending)
	r.want("again at once", r.all[0].send(lock), RateCapped)
	r.want("one who only watches", r.all[2].send(lock), NoRight)
	r.pass(6 * time.Second)
	r.want("six seconds later", r.all[0].send(lock), Pending)
	r.win.input = "Winlogon"
	r.pass(6 * time.Second)
	r.want("on the lock screen", r.all[0].send(lock), SecureDesktop)
}

// Guests among themselves choose the screen; while a member is in, also one who only watches, it is the members' choice.
func TestAGuestChoosesTheScreenWhileNoMemberIsIn(t *testing.T) {
	other := Event{Kind: KindOutput, Output: 2}
	r := newRoom(t, guest)
	r.want("alone", r.all[0].send(other), Pending)
	r = newRoom(t, guest, guest)
	r.want("beside another guest", r.all[1].send(other), Pending)
	for _, m := range []byte{member, 0} {
		r = newRoom(t, m, guest)
		r.want("beside a member", r.all[1].send(other), NoRight)
		r.all[0].app.Leave()
		r.pass(4 * time.Second)
		r.want("the member is gone", r.all[1].send(other), Pending)
	}
	r = newRoom(t, guest, member)
	r.want("a member who came later", r.all[0].send(other), NoRight)
	r.want("the member", r.all[1].send(other), Pending)
}

func TestAWatchingGuestTypesNowhere(t *testing.T) {
	r := newRoom(t, guestWatch)
	g := r.all[0]
	for _, d := range []string{"Default", "Winlogon"} {
		r.win.input = d
		r.pass(3 * time.Second)
		for _, e := range []Event{key("KeyG", true), {Kind: KindText, Units: []uint16{'p'}}, {Kind: KindSAS}, {Kind: KindLock}, {Kind: KindOutput, Output: 2}, {Kind: KindClipGet}, {Kind: KindClipPut, Units: []uint16{'p'}}} {
			r.want(d+": "+string(e.Kind), g.send(e), NoRight)
		}
		r.want(d+": a click", g.button(true, 5), NoRight)
	}
	r.want("nothing arrived", r.win.typed(), "")
}

// Never the clipboard on the secure desktop, nor in the hold after it.
func TestAGuestsClipboardNeverOnTheSecureDesktopOrInTheHold(t *testing.T) {
	r := newRoom(t, guestFiles)
	g := r.all[0]
	no := func(what string) {
		t.Helper()
		r.pass(2 * time.Second) // the cap of puts
		r.want(what+": put", g.send(Event{Kind: KindClipPut, Units: []uint16{'p'}}), SecureDesktop)
		r.want(what+": get", g.send(Event{Kind: KindClipGet}), SecureDesktop)
	}
	r.win.input = "Winlogon"
	no("before the click")
	r.want("the click", g.button(true, 5), Applied)
	g.button(false, 5)
	no("after it")
	r.win.input = "Default"
	no("back, before the click")
	r.want("the click", g.button(true, 5), Applied)
	g.button(false, 5)
	r.pass(2 * time.Second)
	r.want("then", g.send(Event{Kind: KindClipPut, Units: []uint16{'p'}}), Pending)
}

func TestAGuestsPasteWaitsForAMember(t *testing.T) {
	put := Event{Kind: KindClipPut, Units: []uint16{'a'}}
	r := newRoom(t, member, guestFiles)
	m, g := r.all[0], r.all[1]
	m.tap("KeyM")
	r.want("while the member works", g.send(put), Busy)
	r.pass(MemberStill + time.Second)
	r.want("then", g.send(put), Pending)
	r = newRoom(t, guestFiles, guestFiles)
	r.all[0].tap("KeyG")
	r.want("another guest is no member", r.all[1].send(put), Pending)
}

// What a guest's proof of a copy goes by: anything somebody else does, the mouse's moves too, and who comes or goes.
func TestAnythingSomebodyElseDoesIsSeen(t *testing.T) {
	r := newRoom(t, member, guestFiles)
	m, g := r.all[0], r.all[1]
	n := g.app.OthersActs()
	moved := func(what string, yes bool) {
		t.Helper()
		if (g.app.OthersActs() != n) != yes {
			t.Fatalf("%s: seen %v", what, !yes)
		}
		n = g.app.OthersActs()
	}
	g.tap("KeyG")
	g.button(true, 5)
	g.button(false, 5)
	moved("their own", false)
	m.down("KeyM")
	moved("a key", true)
	m.up("KeyM")
	moved("a key-up: Space presses a button then", true)
	m.move(9)
	moved("a move of the mouse", true)
	m.button(true, 9)
	moved("a click", true)
	m.button(false, 9)
	n = g.app.OthersActs()
	m.wheel()
	moved("the wheel", true)
	m.send(Event{Kind: KindText, Units: []uint16{'x'}})
	moved("a text", true)
	x := r.come(guest)
	moved("somebody comes", true)
	x.app.Leave()
	r.all = r.all[:2]
	moved("somebody goes", true)
	r.want("a letter that waited", g.app.HoldsCtrl(), false)
	r.pass(MemberStill)
	g.down("ControlLeft")
	r.want("Ctrl", g.app.HoldsCtrl(), true)
	n = g.app.OthersActs()
	m.down("KeyM") // the guest's Ctrl is let go for it
	moved("a key that frees a guest's Ctrl", true)
	r.want("and it is no longer held", g.app.HoldsCtrl(), false)
}

// 16.
func TestSeatsCtrlAltDelOnceInFiveSecondsForAll(t *testing.T) {
	r := newRoom(t, member, member)
	r.want("A", r.all[0].send(Event{Kind: KindSAS}), Pending)
	r.pass(4 * time.Second)
	r.want("B", r.all[1].send(Event{Kind: KindSAS}), Busy)
	r.pass(6 * time.Second)
	r.want("B later", r.all[1].send(Event{Kind: KindSAS}), Pending)
}

// 18.
func TestSeatsOnePasteAtATime(t *testing.T) {
	put := Event{Kind: KindClipPut, Units: []uint16{'a'}}
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	r.want("A pastes", a.send(put), Pending)
	r.want("B meanwhile", b.send(put), Busy)
	a.app.PasteDone(true, r.now)
	a.down("ControlLeft")
	a.tap("KeyV")
	a.up("ControlLeft")
	r.pass(2 * time.Second) // B's own cap
	r.want("after A's Ctrl+V", b.send(put), Pending)
	b.app.PasteDone(true, r.now)
	r.pass(PasteWait - 100*time.Millisecond)
	r.want("A before 2 s", a.send(put), Busy)
	r.pass(2 * time.Second)
	r.want("A after 2 s", a.send(put), Pending)
	n := b.app.Foreign()
	b.down("ControlLeft")
	b.tap("KeyC")
	b.up("ControlLeft")
	r.want("B's own copy is not foreign", b.app.Foreign(), n)
	a.down("ControlLeft")
	a.tap("KeyX")
	a.up("ControlLeft")
	r.want("A's is", b.app.Foreign(), n+1)
	a.tap("KeyC")
	r.want("a plain c is not", b.app.Foreign(), n+1)
}

// Another screen drops every button and makes every old click stale.
func TestSeatsAnotherScreenIsForAll(t *testing.T) {
	r := newRoom(t, member, member)
	a, b := r.all[0], r.all[1]
	a.button(true, 5)
	old := b.app.Gen()
	a.app.SetScreen(Screen{Out: Rect{1920, 0, 1280, 720}, Monitors: 2, Virt: Rect{0, 0, 3200, 1080}}, 1280, 720, r.now)
	r.want("A's button", len(r.win.mouse), 0)
	r.pass(time.Second)
	r.want("an old click", b.send(Event{Kind: KindButton, Gen: old, X: 5, Y: 5, Button: BtnLeft, Down: true}), StaleGen)
	c := r.come(member)
	if c.app.Gen() != a.app.Gen() || c.app.Gen() == old {
		t.Fatalf("who comes now names generation %d, the others %d", c.app.Gen(), a.app.Gen())
	}
}

// Nobody loses a letter or leaves a key down, whatever comes when.
func TestSeatsRandomTyping(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		r := newRoom(t, member, member, guest)
		held := make([]map[string]bool, 3)
		for i := range held {
			held[i] = map[string]bool{}
		}
		keys := []string{"KeyA", "KeyB", "KeyC", "ShiftLeft", "ControlLeft", "AltRight", "MetaLeft"}
		buttons := make([]bool, 3)
		sent := make([]int, 3)
		for n := 0; n < 600; n++ {
			i := rnd.Intn(3)
			g := r.all[i]
			switch k := keys[rnd.Intn(len(keys))]; rnd.Intn(8) {
			case 0:
				buttons[i] = !buttons[i]
				g.button(buttons[i], 5)
				sent[i]++
			case 1:
				g.move(rnd.Intn(1000))
			default:
				held[i][k] = !held[i][k]
				g.send(key(k, held[i][k]))
				sent[i]++
			}
			r.pass(time.Duration(rnd.Intn(60)) * time.Millisecond)
		}
		for i, g := range r.all {
			for k, is := range held[i] {
				if is {
					g.up(k)
					sent[i]++
				}
			}
			if buttons[i] {
				g.button(false, 5)
				sent[i]++
			}
		}
		r.pass(time.Second)
		if len(r.win.down)+len(r.win.mouse) != 0 {
			t.Fatalf("seed %d: still down at the end: %v %v", seed, r.win.down, r.win.mouse)
		}
		for i, g := range r.all {
			if len(g.got) != sent[i] {
				t.Fatalf("seed %d: person %d has %d answers to %d messages", seed, i, len(g.got), sent[i])
			}
		}
	}
}

// The time this PC stood still is not charged to a letter that waits, but not without end either.
func TestSeatsAPauseIsNotWaiting(t *testing.T) {
	for _, c := range []struct {
		pause, run time.Duration
		ready      bool
	}{
		{0, KeyWait - time.Millisecond, false},
		{0, KeyWait, true},
		{time.Second, KeyWait - time.Millisecond, false},
		{time.Second, KeyWait, true},
		{PauseMost + KeyWait, 0, true},
	} {
		r := newRoom(t, member, member)
		a, b := r.all[0], r.all[1]
		r.want("Shift", a.down("ShiftLeft"), Applied)
		b.down("KeyB")
		r.now = r.now.Add(c.pause)
		b.app.StoodStill(c.pause+time.Minute, r.now) // it began before the letter came: that part does not count
		r.now = r.now.Add(c.run)
		if _, ready := b.app.Waiting(r.now); ready != c.ready {
			t.Errorf("a pause of %v, then %v: ready %v", c.pause, c.run, ready)
		}
	}
}

// The time the PC's injector waited for one person's key is nobody's silence, and no time since a member worked.
func TestSeatsWaitedCountsForNobody(t *testing.T) {
	r := newRoom(t, member, guest)
	m, g := r.all[0], r.all[1]
	m.tap("KeyA")
	r.now = r.now.Add(10 * time.Second)
	m.app.Waited(10*time.Second, r.now)
	r.want("the guest's click right after the wait", g.button(true, 50), Busy)
	m.down("ShiftLeft")
	r.now = r.now.Add(10 * time.Second)
	m.app.Waited(10*time.Second, r.now)
	if key, _ := g.app.inTheWay(Event{Kind: KindText}, r.now, false); !key {
		t.Fatal("whoever holds Shift was taken for dead")
	}
	r.now = r.now.Add(HoldLimit)
	m.app.Waited(HoldLimit, r.now)
	m.app.Tick(r.now)
	if m.app.Held() != 1 {
		t.Fatal("their key was let go for the wait")
	}
	r.now = r.now.Add(DeadHolder)
	if key, _ := g.app.inTheWay(Event{Kind: KindText}, r.now, false); key {
		t.Fatal("somebody who says nothing is waited for")
	}
}
