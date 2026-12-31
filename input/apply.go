// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"encoding/binary"
	"errors"
	"sort"
	"time"
)

// Injector is what the PC does with an accepted event: package inject on
// Windows (built with the tag "input"), a recorder in the tests. All methods
// are called from ONE goroutine (the Applier's caller).
type Injector interface {
	// Desktop: the name of the input desktop now ("Default" while a user
	// works; "Winlogon" on the lock screen, the sign-in screen and a UAC
	// prompt on the secure desktop). "" = cannot be read: no input. It READS
	// the name and never attaches the injector to that desktop
	// (the key-ups of a desktop change go to the desktop they were pressed on).
	Desktop() string
	// Approve: attach to the input desktop if and only if its name is desk,
	// else ErrDesktopChanged. Every later call sends only while the input
	// desktop is still desk (Deliver): a short insert on another desktop
	// sends nothing more.
	Approve(desk string) error
	Key(scan uint16, ext, down bool) error
	Text(units []uint16) error
	// Pointer events. move=false: the button changes where the pointer is.
	Move(nx, ny int32) error
	Button(b byte, down, move bool, nx, ny int32) error
	Wheel(dy, dx int16, nx, ny int32) error
	// Geometry: the captured output and the virtual screen, in physical
	// pixels. ok=false when the worker is not per-monitor DPI aware.
	Geometry() (out, virt Rect, ok bool)
	// Layout: the LANGID of the keyboard layout of the foreground window's
	// thread (0 = unknown).
	Layout() uint16
}

// Rights the applier knows, as bits (the grant's own values).
const (
	RightInput      = 2
	RightClipToPC   = 4
	RightClipFromPC = 8
	RightFiles      = 16
	RightGuest      = 32 // the word `guest`: never gives (seats.go, rule 17)
)

// HoldLimit: a key held this long with no repeat is released by the PC
// itself (a page that vanished); the PC's own floor under the page's release rule.
const HoldLimit = 30 * time.Second

// Pending: the result of a SAS or clipboard message that passed every check;
// the caller carries it out away from the input goroutine and
// acknowledges it when done.
const Pending Result = 0

// Applier is the PC's ONLY door for input: every forwarded message passes
// its checks, in this order, before anything reaches the Injector:
//
//	stopped -> no key (a grant with no input right) -> the PC's MAC ->
//	sequence -> body -> channel -> right of the kind -> expiry -> cap ->
//	desktop (Default, or a secure desktop the streamer allows) -> the hold
//	after a desktop change (SecureSettle, then keys wait for a click) ->
//	scan code / picture generation / geometry -> inject
//
// One Applier is ONE person's: their key, session, numbers, limits, what they
// hold and their click after a hold. What exists once, however many people are
// on the PC, is the Desk (seats.go), which every Applier of a picture shares.
type Applier struct {
	*Desk

	key     []byte
	session [16]byte
	rights  byte
	expiry  func() time.Time

	win     [2]Window
	lim     *Limiter
	held    map[Key]time.Time
	buttons map[byte]bool
	stopped bool

	onSecure bool // the last message was handled on a desktop that is not "Default", or in the hold
	// The hold after a desktop change (only where secure desktops are
	// allowed): needClick = keys and typed text wait for THIS person's click or
	// wheel turn that names the current picture generation; holdMoved = the
	// hold's word changed since TakeHoldChange; lastWord = what Tick last saw.
	needClick bool
	holdMoved bool
	lastWord  string
	onDesk    bool  // the last message met a desktop that is not "Default"
	notes     []Ack // releases the PC made by itself, for the key log
	partial   [2]int
	text      lastText // each person's own: the rest of ONE long text

	person // what the rules for several people remember of this one (seats.go)

	Counts map[Result]uint64
	Moves  uint64 // moves applied (not acknowledged one by one)
	// SecureApplied: messages applied on a secure desktop (keys, typed
	// text, clicks and wheel turns; moves not counted), for the session's
	// statistics.
	SecureApplied uint64
}

// Desk is what the PC has once: the injector, the input desktop, the picture
// and its generation, the screen, the first second of a hold. seats: everybody
// who is on the picture.
type Desk struct {
	inj  Injector
	picW int
	picH int
	// the size of the screen the picture shows: picW, picH unless it was made smaller (Full)
	fullW, fullH int
	gen          uint16
	desk         string

	// The input desktops besides "Default" that input may reach (the
	// streamer sets them; empty = Default only), and when the input
	// desktop last changed.
	secure    map[string]bool
	changedAt time.Time
	picWait   bool // the caller: the page's picture is not of the input desktop yet (WaitPicture)
	fresh     bool // the first look at the desktop has not been taken yet (Begin)
	// The screen the picture is of, from the first change of screen on
	// (BeginSwitch, SetScreen). Until then it is "not said": the injector's
	// own word is used, exactly as before a PC could show more than its main
	// screen, and a session that never changes screen never leaves that path.
	scr        screenHeld
	switching  bool      // a change of screen was asked for and its first picture has not come (BeginSwitch)
	switchAt   time.Time // when it was asked
	switchedAt time.Time // when the last asked change's first picture came (or the wait for it was given up)

	seats []*Applier
	crowd // what the rules for several people remember of the PC (seats.go)
}

// NewApplier: key is the input key opened from the grant (nil for a grant
// without an input or clipboard right: then nothing ever passes).
func NewApplier(session [16]byte, key []byte, rights byte, picW, picH int, inj Injector, expiry func() time.Time) *Applier {
	d := &Desk{picW: picW, picH: picH, fullW: picW, fullH: picH, inj: inj, gen: 1, fresh: true}
	if inj != nil {
		d.desk = inj.Desktop()
	}
	return d.seat(session, key, rights, expiry)
}

func (d *Desk) seat(session [16]byte, key []byte, rights byte, expiry func() time.Time) *Applier {
	a := &Applier{Desk: d, key: key, session: session, rights: rights, expiry: expiry,
		lim: NewLimiter(), held: map[Key]time.Time{}, buttons: map[byte]bool{}, Counts: map[Result]uint64{}}
	d.seats = append(d.seats, a)
	return a
}

// SecureSettle: after the input desktop changes (to a secure one: sign-in,
// the Ctrl+Alt+Del menu, a UAC prompt; or back from one), all input is
// refused this long. It is only the floor of the hold: after it, keys and
// typed text still wait for a click (below).
//
// Why a click and not only a time: keys carry no picture generation, and a
// key may arrive late for ordinary reasons (a lost packet waits for its
// retransmission, and everything behind it waits too; the new picture is the
// largest frame on the slowest link). A burst typed for a window on the
// user's desktop while a prompt comes up would otherwise land in the prompt
// (an Enter there approves an elevation nobody saw), and the rest of a
// password typed into the sign-in box would land in whatever window has the
// focus once it closes. A button or wheel message travels on the same
// ordered channel as the keys and names the picture generation, so when one
// naming the CURRENT generation has been applied, every key behind it was
// sent after the page knew of the change. Moves travel on their own channel
// and never count.
const SecureSettle = time.Second

// AllowSecureDesktops: the input desktops besides "Default" that keys, typed
// text and the pointer may reach ("Winlogon"). Ctrl+Alt+Del and the
// clipboard are never applied there. Called once, before the first Apply;
// with no names the Applier keeps to Default only.
func (a *Applier) AllowSecureDesktops(names ...string) {
	for _, n := range names {
		if n == "" || n == "Default" {
			continue
		}
		if a.secure == nil {
			a.secure = map[string]bool{}
		}
		a.secure[n] = true
	}
}

// InputAllowedOn: whether input (keys, text, pointer) may reach desktop d
// at all (the settle time aside). The same for a guest who has input: whoever
// gave them the mouse and keyboard lets them sign in and answer a prompt too.
func (a *Applier) InputAllowedOn(d string) bool {
	return d == "Default" || (d != "" && a.secure[d])
}

// holds: the hold applies (a build that types on a secure desktop). Without
// it the Applier keeps to Default only, as before secure desktops.
func (a *Applier) holds() bool { return a.secure != nil }

// Begin: the first look at the input desktop, before the first message. A
// session that STARTS on a secure desktop starts in the hold (a reconnect
// while a prompt came up in the gap must not get the keys still being typed).
// Apply and Tick call it too when the caller did not.
func (a *Applier) Begin(now time.Time) {
	if !a.fresh {
		return
	}
	a.fresh = false
	if a.holds() && a.desk != "Default" {
		a.changedAt = now
		a.everyoneClicks()
	}
}

// everyoneClicks: from here each person has to click for themselves before
// their keys go in.
func (a *Applier) everyoneClicks() {
	for _, s := range a.seats {
		s.needClick = true
		s.holdMoved = true
	}
}

// Settling: the input desktop changed less than SecureSettle ago, or the
// caller says the picture is not of the new desktop yet (WaitPicture), in a
// build that types on a secure desktop; all input is refused until then.
func (a *Applier) Settling(now time.Time) bool {
	return a.holds() && !a.changedAt.IsZero() && (now.Sub(a.changedAt) < SecureSettle || a.picWait)
}

// WaitPicture: the caller says whether the picture the page is sent is still
// not one of the input desktop (after a change of it, the capture has not yet
// handed out a picture of the new desktop: the encoder then sends the old
// desktop's picture again). While it is on, the hold stays in its settle
// whatever the time says: nothing is applied and the word stays HoldWait, so
// the page is never asked for a click on a picture of the old desktop.
// Returns true when it changed.
func (a *Applier) WaitPicture(on bool) bool {
	if a.picWait == on {
		return false
	}
	a.picWait = on
	return true
}

// WaitsForPicture: WaitPicture is on.
func (a *Applier) WaitsForPicture() bool { return a.picWait }

// SettleEnds: when the current settle time ends (zero when there is none),
// so the caller can tell the page at that moment and not a tick later. It is
// the floor only: WaitPicture can hold the settle past it.
func (a *Applier) SettleEnds() time.Time {
	if !a.holds() || a.changedAt.IsZero() {
		return time.Time{}
	}
	return a.changedAt.Add(SecureSettle)
}

// WaitsForClick: keys and typed text are refused until a click or a wheel
// turn naming the current generation is applied.
func (a *Applier) WaitsForClick() bool { return a.holds() && a.needClick }

// Holding: inside the hold (the settle time, or waiting for the click).
func (a *Applier) Holding(now time.Time) bool { return a.Settling(now) || a.WaitsForClick() }

// Hold word values for the page (InputState.Hold).
const (
	HoldWait  = "wait"  // the settle time: nothing is applied
	HoldClick = "click" // keys and typed text wait for a click on the picture
)

// HoldWord: "" (no hold), HoldWait or HoldClick. "" also where input may not
// reach the input desktop at all (a screen saver, a desktop the build does not
// type on): a click there would be refused, so the page must not ask for one.
func (a *Applier) HoldWord(now time.Time) string {
	if !a.InputAllowedOn(a.desk) {
		return ""
	}
	switch {
	case a.Settling(now):
		return HoldWait
	case a.WaitsForClick():
		return HoldClick
	}
	return ""
}

// TakeHoldChange: the hold began or a click ended it since the last call
// (the caller tells the page; the end of the settle time is SettleEnds).
func (a *Applier) TakeHoldChange() bool {
	h := a.holdMoved
	a.holdMoved = false
	return h
}

// OnSecureDesktop: the last message Apply handled met an input desktop that
// is not "Default", or came inside the hold after a desktop change (applied
// there, or refused because of it). The key log marks every key and typed
// text of such a message as a password field: in the hold they are the rest
// of what was being typed into the secure screen, or the first keys aimed at
// it.
func (a *Applier) OnSecureDesktop() bool { return a.onSecure }

// Gen: the picture generation clicks must name. It starts at 1 and moves on
// every change of the input desktop.
func (a *Applier) Gen() uint16         { return a.gen }
func (a *Applier) DesktopName() string { return a.desk }

// TakeNotes: the releases the PC made by itself since the last call, one
// acknowledgement each (channel AckPCRelease), so the key log says what the
// PC let go of and why. The caller sends them in order with the
// other acknowledgements.
func (a *Applier) TakeNotes() []Ack {
	n := a.notes
	a.notes = nil
	return n
}

// Partial: for the last Apply that answered InjectFailed after a short
// insert, how many events Windows inserted and of how many (0, 0 otherwise).
func (a *Applier) Partial() (n, m int) { return a.partial[0], a.partial[1] }

// Header: the channel and sequence of a forwarded message, read without
// trusting anything (for the acknowledgement of a refusal).
func Header(fwd []byte) (byte, uint64) {
	if len(fwd) < 9 {
		return 0, 0
	}
	return fwd[0], binary.BigEndian.Uint64(fwd[1:9])
}

// Apply one forwarded message. The Event is returned for the caller's own
// handling of a Pending result (SAS, clipboard).
func (a *Applier) Apply(fwd []byte, now time.Time) (ch byte, seq uint64, res Result, ev Event) {
	return a.ApplyCame(fwd, now, now)
}

// ApplyCame: Apply for a message that waited for its turn since came. Only the caps count by that time: what
// came at a person's pace is not a flood because it was queued. Every other check is of now.
func (a *Applier) ApplyCame(fwd []byte, now, came time.Time) (ch byte, seq uint64, res Result, ev Event) {
	ch, seq = Header(fwd)
	a.partial = [2]int{}
	a.onSecure = false
	a.onDesk = false
	res, ev = a.apply(fwd, now, came)
	if res != Waits { // it has not been tried yet: TakeWaiting says what became of it
		a.text.see(ev, res, came)
	}
	a.count(res, ev)
	return
}

func (a *Applier) count(res Result, ev Event) {
	if res != Pending && res != Waits {
		if ev.Kind == KindMove && res == Applied {
			a.Moves++
		} else {
			a.Counts[res]++
			if res == Applied && a.onDesk {
				a.SecureApplied++
			}
		}
	}
}

// mayPasteFiles: the clipboard's right, that of files, and no guest.
func mayPasteFiles(rights byte) bool {
	return rights&(RightClipToPC|RightFiles|RightGuest) == RightClipToPC|RightFiles
}

func (a *Applier) right(kind byte) bool {
	if a.guest() && (!guestMay(kind) || kind == KindOutput && a.memberIn()) {
		return false // another screen is another picture for everybody: the members' choice while one is in
	}
	switch kind {
	case KindClipPut:
		return a.rights&RightClipToPC != 0
	case KindClipFiles:
		return mayPasteFiles(a.rights)
	case KindClipGet:
		return a.rights&RightClipFromPC != 0
	}
	return a.rights&RightInput != 0
}

// letsGoHeld: ev is the up of a key or a button this person holds down, or whose down was refused them (rule 10:
// until it, what they type is refused). No cap refuses it: that would leave it down, and there are never more of
// them than downs.
func (a *Applier) letsGoHeld(ev Event) bool {
	switch {
	case ev.Down:
		return false
	case ev.Kind == KindKey:
		k := Key{ev.Scan, ev.Extended()}
		_, held := a.held[k]
		_, refused := a.refused[k]
		return held || refused
	case ev.Kind == KindButton:
		_, refused := a.unpressed[ev.Button]
		return a.buttons[ev.Button] || refused
	}
	return false
}

func (a *Applier) apply(fwd []byte, now, came time.Time) (Result, Event) {
	if a.stopped {
		return Stopped, Event{}
	}
	if a.key == nil || a.rights&(RightInput|RightClipToPC|RightClipFromPC) == 0 {
		return NoRight, Event{}
	}
	c, err := CheckPC(a.key, a.session, fwd)
	if err != nil {
		return BadMAC, Event{}
	}
	w := &a.win[0]
	if c.Ch == ChanMove {
		w = &a.win[1]
	}
	if !w.Take(c.Seq) {
		return Replay, Event{}
	}
	a.heard = now
	if c.Ch == ChanIn {
		a.lastSeq = c.Seq
	}
	ev, err := Decode(c.Body)
	if err != nil || Channel(ev.Kind) != c.Ch {
		return BadBody, Event{}
	}
	if !a.right(ev.Kind) {
		return NoRight, ev
	}
	if a.expiry != nil && now.After(a.expiry()) {
		a.releaseAll(ReasonGrantExpired)
		return Expired, ev
	}
	if !a.lim.Allow(ev, came) && !a.letsGoHeld(ev) {
		return a.answered(ev, RateCapped), ev
	}
	if ev.Kind == KindRelease {
		a.releaseAll(0) // the page's own message: its acknowledgement is its log line
		a.forget()
		return Applied, ev
	}
	a.arrived(ev, now)
	if a.behind(ev) {
		return a.wait(c.Seq, ev, now, came), ev
	}
	res := a.answered(ev, a.do(ev, now, came))
	if res == Waits {
		a.wait(c.Seq, ev, now, came)
	}
	return res, ev
}

// do: everything after the message itself was found good: the desktop, the
// hold, what other people are doing, then Windows. A message that waited behind
// somebody else's key comes here once more when its turn comes. came: when it came.
func (a *Applier) do(ev Event, now, came time.Time) Result {
	if a.inj == nil {
		return NotInThisBuild
	}
	d := a.checkDesktop(now)
	a.onDesk = d != "Default"
	a.onSecure = a.onDesk || a.Holding(now)
	if ev.Kind == KindOutput {
		// Another screen: it reaches no desktop (the capture changes, nothing
		// is typed or clicked), so it is allowed on a secure desktop and in a
		// hold. The caller looks the id up in the PC's list and starts it
		// (BeginSwitch); not while one is on its way, nor right after one.
		if a.switching || (!a.switchedAt.IsZero() && now.Sub(a.switchedAt) < SwitchGap) {
			return Busy
		}
		return Pending
	}
	// A secure desktop while another screen than the main one is shown: the
	// sign-in, lock and consent screens are drawn on the main screen, so a
	// click on the picture would end the hold for a prompt nobody is looking
	// at. Nothing but Ctrl+Alt+Del is applied there until the main screen is
	// the one shown.
	if a.onDesk && a.scr.set && !a.scr.main && ev.Kind != KindSAS {
		return SecureDesktop
	}
	// Sign-in, the Ctrl+Alt+Del menu, UAC on the secure desktop: typed into
	// only where AllowSecureDesktops names it, never the clipboard. After any
	// change of the input desktop (towards a secure one or away from it):
	// nothing in the first SecureSettle, then keys and typed text only after
	// a click or a wheel turn naming the current generation.
	if a.onDesk && !a.InputAllowedOn(d) {
		return SecureDesktop
	}
	if a.Settling(now) {
		return SecureDesktop
	}
	// The clipboard: never on a secure desktop, and never inside the hold on
	// the user's desktop either. Until the click, the technician may still be
	// looking at the picture of the sign-in box or the prompt: a paste meant
	// for it (a password) must not land on the user's clipboard, and the
	// user's clipboard is not read for somebody who has not seen the desktop.
	if (a.onDesk || a.WaitsForClick()) && (ev.Kind == KindClipPut || ev.Kind == KindClipFiles || ev.Kind == KindClipGet) {
		return SecureDesktop
	}
	// Lock: there is nothing to lock on a secure desktop (it is the lock screen, or Windows takes no lock there).
	if a.onDesk && ev.Kind == KindLock {
		return SecureDesktop
	}
	// Ctrl+Alt+Del is allowed there: the lock screen that asks for it is
	// itself on the secure desktop, and it approves nothing.
	if (ev.Kind == KindKey || ev.Kind == KindText) && a.WaitsForClick() {
		return SecureDesktop
	}
	if res, stop := a.others(ev, now); stop { // only with several people (seats.go)
		return res
	}
	if a.inj.Approve(d) != nil {
		return SecureDesktop // it changed between the look and the attach
	}
	switch ev.Kind {
	case KindSAS, KindLock, KindClipPut, KindClipFiles, KindClipGet:
		a.asked(ev.Kind, now)
		return Pending // the service's or the user helper's work, off this goroutine
	case KindKey:
		if !Allowed(ev.Scan, ev.Extended()) {
			return BadCode
		}
		k := Key{ev.Scan, ev.Extended()}
		began := time.Now()
		if err := a.inj.Key(ev.Scan, ev.Extended(), ev.Down); err != nil {
			return a.failed(err)
		}
		if ev.Down {
			a.held[k] = now.Add(time.Since(began)) // held since it went down, not since an injector began to wait (Waiter)
		} else {
			delete(a.held, k)
		}
		a.pressed(k, ev.Down, now)
		return Applied
	case KindText:
		if res := a.text.failedFor(came); res != Applied {
			if res == InjectFailed {
				a.partial = [2]int{0, 2 * len(ev.Units)}
			}
			return res
		}
		a.typesNow()
		if err := a.inj.Text(ev.Units); err != nil {
			a.text.tried = time.Now()
			return a.failed(err)
		}
		return Applied
	}
	// pointer kinds
	if ev.Gen != a.gen {
		return StaleGen
	}
	var out, virt Rect
	var ok bool
	if !a.scr.set {
		out, virt, ok = a.inj.Geometry()
		if !ok {
			return NotDPIAware
		}
	} else {
		// The picture's own screen, and only while Windows' screens are what
		// the capture counted when it said so: a click in flight while a
		// monitor goes away must not be mapped with a rectangle that now
		// means another screen (ScreenMoved: the generation it names is the
		// right one). Nothing is remembered about this check: the
		// live numbers are read for every event, so it is true again the
		// moment Windows and the capture agree again.
		var mon int
		if _, virt, mon, ok = geometryOf(a.inj); !ok {
			return NotDPIAware
		}
		if a.scr.none || virt != a.scr.virt || (mon >= 0 && mon != a.scr.monitors) {
			return ScreenMoved
		}
		out = a.scr.out
	}
	if int(ev.X) >= a.picW || int(ev.Y) >= a.picH {
		return OutOfPicture
	}
	nx, ny, ok := Absolute(FromScaled(ev.X, a.picW, a.fullW), FromScaled(ev.Y, a.picH, a.fullH), a.fullW, a.fullH, out, virt)
	if !ok {
		return OutOfPicture
	}
	var e error
	switch ev.Kind {
	case KindMove:
		e = a.inj.Move(nx, ny)
	case KindButton:
		if e = a.inj.Button(ev.Button, ev.Down, true, nx, ny); e == nil {
			if ev.Down {
				a.buttons[ev.Button] = true
			} else {
				delete(a.buttons, ev.Button)
			}
		}
	case KindWheel:
		e = a.inj.Wheel(ev.DY, ev.DX, nx, ny)
	}
	if e != nil {
		return a.failed(e)
	}
	if a.needClick && (ev.Kind == KindWheel || (ev.Kind == KindButton && ev.Down)) {
		// A button press or wheel turn on the ordered channel, naming the
		// current generation (checked above): keys behind it were sent after
		// the page knew of the change. A move never counts (its channel is
		// unordered), nor a button-up: the page sends ups by itself (window
		// blur, page hidden) for a button held through the change.
		a.needClick = false
		a.holdMoved = true
	}
	a.owner, a.ownedAt = a, now
	return Applied
}

// lastText: the text message handled last, while nothing but moves came behind it. The page cuts a long text
// into messages of MaxTextUnits and sends them at once. Once one of them did not go in, the rest does not
// either: a text with a hole is worse than one that ends, and the page is told of each. And what already waited
// when the injector failed is not tried: every message would wait for a field that does not answer again.
type lastText struct {
	res   Result    // what became of it; 0: no such message
	full  bool      // the page may have cut there
	came  time.Time // when it came
	tried time.Time // when the injector failed for it, or for the one this one is refused for
}

// oneText: messages of one text come at once, or nearly. Longer than this after the one before came, or failed,
// a technician may have typed it again.
const oneText = 2 * time.Second

// failedFor: why a text message right behind it, which came then, is not tried; Applied: it is.
func (l *lastText) failedFor(came time.Time) Result {
	if l.res == 0 || l.res == Applied {
		return Applied
	}
	if came.Before(l.tried) || l.full && (came.Sub(l.came) < oneText || came.Sub(l.tried) < oneText) {
		return l.res
	}
	return Applied
}

func (l *lastText) see(ev Event, res Result, came time.Time) {
	switch ev.Kind {
	case 0, KindMove: // 0: not a message of this session
	case KindText:
		if res == Applied {
			l.tried = time.Time{}
		}
		l.res, l.full, l.came = res, len(ev.Units) == MaxTextUnits, came
	default:
		*l = lastText{}
	}
}

// failed: what an injector error means. Nothing inserted because the input
// desktop changed = SecureDesktop (it was never typed into). Anything else is
// InjectFailed, with "n of m" kept when part of the call was inserted. ErrCut: Stopped, nothing was sent.
func (a *Applier) failed(err error) Result {
	if errors.Is(err, ErrCut) {
		return Stopped
	}
	var ie *InsertError
	if errors.As(err, &ie) {
		if ie.Changed && ie.N == 0 {
			return SecureDesktop
		}
		a.partial = [2]int{ie.N, ie.M}
	}
	return InjectFailed
}

// checkDesktop: a change of the input desktop releases everything held (a
// held Shift must not leak into the sign-in screen) and moves the generation
// on (a click aimed at the old picture never lands on the new one).
func (a *Applier) checkDesktop(now time.Time) string {
	if a.inj == nil {
		return ""
	}
	a.Begin(now)
	d := a.inj.Desktop()
	if d != a.desk {
		a.changedAt = now
		if a.holds() {
			a.everyoneClicks() // the hold: see SecureSettle
		}
		// The injector is still attached to the OLD desktop (Desktop only
		// reads), so these key-ups go where the keys went down; if the old
		// desktop no longer takes input, Deliver sends nothing to the new one.
		for _, s := range a.seats {
			s.releaseAll(ReasonDesktopChange)
			s.deskMoved = s != a
		}
		a.desk = d
		a.gen++
		if a.gen == 0 {
			a.gen = 1
		}
	}
	return d
}

// Resize: the picture the page sees now has another size (the screen changed resolution and the
// session goes on). Clicks are mapped with the new size from here, the generation moves on (a click
// aimed at the old picture is refused as stale, never mapped to the new one), and every held mouse
// button is let go (its up would name the old generation and be refused, leaving it down). Held keys
// stay held: typing goes on. Returns false when the size is the one already in use.
func (a *Applier) Resize(w, h int) bool { return a.ResizeOf(w, h, w, h) }

// ResizeOf: Resize for a picture of w x h that shows a screen of fullW x fullH, made smaller. The
// screen's size alone may change (two screen sizes can give one picture size): that counts too.
func (a *Applier) ResizeOf(w, h, fullW, fullH int) bool {
	if w == a.picW && h == a.picH && fullW == a.fullW && fullH == a.fullH {
		return false
	}
	a.picW, a.picH, a.fullW, a.fullH = w, h, fullW, fullH
	if a.scr.set && !a.scr.none {
		// The same screen at another size. The size the picture SHOWS is written, which
		// is the screen's size less at most one odd row or column: enough for
		// the "picture not larger than its screen" check until SeeScreen says
		// the rectangle exactly. Its place is not touched.
		a.scr.out.W, a.scr.out.H = int32(fullW), int32(fullH)
	}
	a.dropButtons()
	a.gen++
	if a.gen == 0 {
		a.gen = 1
	}
	return true
}

// dropButtons: every held mouse button is let go where the pointer is.
func (a *Applier) dropButtons() {
	for _, s := range a.seats {
		if !s.stopped {
			s.dropOwnButtons(ReasonScreenSize)
		}
	}
}

func (a *Applier) dropOwnButtons(reason byte) {
	if a.inj == nil {
		return
	}
	n := 0
	for b := byte(BtnLeft); b <= BtnX2; b++ {
		if a.buttons[b] {
			_ = a.inj.Button(b, false, false, 0, 0)
			delete(a.buttons, b)
			a.cameUp()
			n++
		}
	}
	if n > 0 {
		a.notes = append(a.notes, ReleaseAck(reason, nil))
	}
}

// ---- more than one screen ----------------------------------------------------------------------

// SwitchGap: after an asked change of screen showed its first picture, the
// next one is refused (Busy) this long. Each change is a new encoder and a
// whole key frame.
const SwitchGap = 2 * time.Second

// SwitchWait: an asked change of screen whose first picture has not come
// after this long is given up by the caller (SwitchOverdue, GiveUpSwitch), so
// a capture that never answers cannot hold the pointer for the rest of a
// session.
const SwitchWait = 5 * time.Second

// Screen is the screen the picture is of, as the capture said it, with
// Windows' own numbers as the capture read them at that moment.
type Screen struct {
	Out      Rect // its rectangle on the desktop, physical pixels
	Main     bool // it is the main screen
	Monitors int  // how many monitors Windows counted
	Virt     Rect // the rectangle of all screens together (the virtual screen)
}

type screenHeld struct {
	set      bool // a change of screen happened in this session: the picture's screen is the capture's word
	none     bool // no rectangle to map with (between an asked change and its first picture)
	out      Rect
	main     bool
	virt     Rect
	monitors int
}

// screenGeometer: an injector that reads the virtual screen and the monitor
// count in one call (the Windows one does: one trip to its thread per pointer
// event, not two). Another injector is asked Geometry, and Monitors when it
// has it; one that cannot count monitors is taken as never changing (-1).
type screenGeometer interface {
	ScreenGeometry() (out, virt Rect, monitors int, ok bool)
}

func geometryOf(inj Injector) (out, virt Rect, monitors int, ok bool) {
	if g, is := inj.(screenGeometer); is {
		return g.ScreenGeometry()
	}
	out, virt, ok = inj.Geometry()
	monitors = -1
	if m, is := inj.(interface{ Monitors() int }); is {
		monitors = m.Monitors()
	}
	return
}

func (a *Applier) take(s Screen) {
	a.scr = screenHeld{set: true, out: s.Out, main: s.Main, virt: s.Virt, monitors: s.Monitors}
}

// SeeScreen: Windows' screens changed and the picture is still of the same
// screen at the same place (a monitor added beside it, its size said exactly).
// The capture's new numbers are taken; no generation moves. Before the first
// change of screen in a session this does nothing (the injector's own word is
// in use), and so it does while an asked change is on its way.
func (a *Applier) SeeScreen(s Screen) {
	if a.scr.set && !a.scr.none {
		a.take(s)
	}
}

// BeginSwitch: another screen was asked for and the capture starts on it.
// From here no click, move or wheel is mapped (ScreenMoved) until SetScreen: the
// picture on the way is not of the screen the rectangle names. Inside the
// settle time after a change of the input desktop the settle starts again.
func (a *Applier) BeginSwitch(now time.Time) {
	if !a.scr.set {
		a.scr.main = true // every session starts on the main screen
	}
	a.switching, a.switchAt = true, now
	a.scr.set, a.scr.none = true, true
	if a.holds() && !a.changedAt.IsZero() && now.Sub(a.changedAt) < SecureSettle {
		a.changedAt = now
		a.holdMoved = true
	}
}

// Switching: an asked change of screen is on its way.
func (a *Applier) Switching() bool { return a.switching }

// SwitchOverdue: an asked change has waited longer than SwitchWait for its
// first picture.
func (a *Applier) SwitchOverdue(now time.Time) bool {
	return a.switching && now.Sub(a.switchAt) > SwitchWait
}

// GiveUpSwitch: the asked change is over without a picture. Another screen
// may be asked for again (after SwitchGap); the pointer stays unmapped until
// the capture says which screen the picture is of (SetScreen: the caller asks
// it for the main screen).
func (a *Applier) GiveUpSwitch(now time.Time) {
	if a.switching {
		a.switching, a.switchedAt = false, now
	}
}

// Full: the picture of the session's first frame shows a screen of w x h, made smaller. Before Begin.
func (a *Applier) Full(w, h int) { a.fullW, a.fullH = fullOf(a.picW, a.picH, w, h) }

// fullOf: a size that is not said is the picture's own.
func fullOf(w, h, fullW, fullH int) (int, int) {
	if fullW <= 0 || fullH <= 0 {
		return w, h
	}
	return fullW, fullH
}

// SetScreen: the picture is of this screen from its next frame on (the
// capture's first picture of it is in hand and nothing of it was encoded
// yet). The picture size is w x h, the generation moves on, held mouse
// buttons are let go (keys stay: typing goes on wherever the focus is), and
// an asked change is over.
func (a *Applier) SetScreen(s Screen, w, h int, now time.Time) { a.SetScreenOf(s, w, h, w, h, now) }

// SetScreenOf: SetScreen for a picture of w x h that shows a screen of fullW x fullH, made smaller.
func (a *Applier) SetScreenOf(s Screen, w, h, fullW, fullH int, now time.Time) {
	fullW, fullH = fullOf(w, h, fullW, fullH)
	a.picW, a.picH, a.fullW, a.fullH = w, h, fullW, fullH
	a.dropButtons()
	a.gen++
	if a.gen == 0 {
		a.gen = 1
	}
	a.take(s)
	if a.switching {
		a.switching, a.switchedAt = false, now
	}
}

// HiddenSecure: on desktop d input is dropped because the screen shown is not
// the main one (where Windows draws its secure screens). A desktop that could
// not be read ("") counts as not the user's, as it does when a message is
// applied.
func (a *Applier) HiddenSecure(d string) bool {
	return d != "Default" && a.scr.set && !a.scr.main
}

// Tick: once a second from the same goroutine. Releases a key held past
// HoldLimit without a repeat, everything once the grant expired, and follows
// the desktop. Returns true when the state the page shows changed.
func (a *Applier) Tick(now time.Time) bool {
	if a.stopped || a.inj == nil {
		return false
	}
	if a.expiry != nil && now.After(a.expiry()) {
		a.releaseAll(ReasonGrantExpired)
	}
	for _, k := range sortedKeys(a.held) {
		if now.Sub(a.held[k]) > HoldLimit {
			a.up(k)
			a.notes = append(a.notes, ReleaseAck(ReasonHeld30s, &k))
		}
	}
	if len(a.buttons) > 0 && now.Sub(a.heard) > ButtonLimit { // rule 12
		a.dropOwnButtons(ReasonHeld30s)
	}
	g := a.gen
	a.checkDesktop(now)
	// The page's state also changes when the hold's word does (the settle
	// time ends, a click ended the wait).
	w := a.HoldWord(now)
	changed := g != a.gen || w != a.lastWord || a.deskMoved
	a.lastWord, a.deskMoved = w, false
	return changed
}

// Held: how many keys and buttons the PC holds down for this session.
func (a *Applier) Held() int { return len(a.held) + len(a.buttons) }

// ReleaseFor: the PC lets go of everything for a reason of its own or the
// server's (ReasonServerRelease); noted for the key log when anything was held.
func (a *Applier) ReleaseFor(reason byte) { a.releaseAll(reason) }

// releaseAll: key-up for every key and button-up for every button this
// session pressed and did not release. Errors are ignored: there is nothing
// better to do with a key that will not come up than try the others. reason
// 0 = the page's own release message (logged by its own acknowledgement).
func (a *Applier) releaseAll(reason byte) {
	if a.inj == nil {
		return
	}
	n := 0
	for _, k := range sortedKeys(a.held) {
		a.up(k)
		n++
	}
	for b := byte(BtnLeft); b <= BtnX2; b++ {
		if a.buttons[b] {
			_ = a.inj.Button(b, false, false, 0, 0)
			delete(a.buttons, b)
			a.cameUp()
			n++
		}
	}
	if n > 0 && reason != 0 {
		a.notes = append(a.notes, ReleaseAck(reason, nil))
	}
}

// Stop: release everything and accept nothing more, ever (the session is
// ending: Stop from the server, the control connection lost or silent).
func (a *Applier) Stop() {
	a.releaseAll(ReasonStopped)
	a.stopped = true
	a.forget()
}

// Stopped: Stop was called.
func (a *Applier) Stopped() bool { return a.stopped }

func sortedKeys(m map[Key]time.Time) []Key {
	ks := make([]Key, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].Scan != ks[j].Scan {
			return ks[i].Scan < ks[j].Scan
		}
		return !ks[i].Ext && ks[j].Ext
	})
	return ks
}
