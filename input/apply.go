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
//	desktop -> scan code / picture generation / geometry -> inject
type Applier struct {
	key     []byte
	session [16]byte
	rights  byte
	picW    int
	picH    int
	inj     Injector
	expiry  func() time.Time

	win     [2]Window
	lim     *Limiter
	held    map[Key]time.Time
	buttons map[byte]bool
	gen     uint16
	desk    string
	stopped bool
	notes   []Ack // releases the PC made by itself, for the key log
	partial [2]int

	Counts map[Result]uint64
	Moves  uint64 // moves applied (not acknowledged one by one)
}

// NewApplier: key is the input key opened from the grant (nil for a grant
// without an input or clipboard right: then nothing ever passes).
func NewApplier(session [16]byte, key []byte, rights byte, picW, picH int, inj Injector, expiry func() time.Time) *Applier {
	a := &Applier{key: key, session: session, rights: rights, picW: picW, picH: picH, inj: inj, expiry: expiry,
		lim: NewLimiter(), held: map[Key]time.Time{}, buttons: map[byte]bool{}, gen: 1, Counts: map[Result]uint64{}}
	if inj != nil {
		a.desk = inj.Desktop()
	}
	return a
}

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
	ch, seq = Header(fwd)
	a.partial = [2]int{}
	res, ev = a.apply(fwd, now)
	if res != Pending {
		if ev.Kind == KindMove && res == Applied {
			a.Moves++
		} else {
			a.Counts[res]++
		}
	}
	return
}

func (a *Applier) right(kind byte) bool {
	switch kind {
	case KindClipPut:
		return a.rights&RightClipToPC != 0
	case KindClipGet:
		return a.rights&RightClipFromPC != 0
	}
	return a.rights&RightInput != 0
}

func (a *Applier) apply(fwd []byte, now time.Time) (Result, Event) {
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
	if !a.lim.Allow(ev, now) {
		return RateCapped, ev
	}
	if ev.Kind == KindRelease {
		a.releaseAll(0) // the page's own message: its acknowledgement is its log line
		return Applied, ev
	}
	if a.inj == nil {
		return NotInThisBuild, ev
	}
	if a.checkDesktop() != "Default" {
		// Lock screen, sign-in, UAC: viewed, never typed into, and the
		// clipboard is never used there.
		return SecureDesktop, ev
	}
	if a.inj.Approve("Default") != nil {
		return SecureDesktop, ev // it changed between the look and the attach
	}
	switch ev.Kind {
	case KindSAS, KindClipPut, KindClipGet:
		return Pending, ev // the service's or the user helper's work, off this goroutine
	case KindKey:
		if !Allowed(ev.Scan, ev.Extended()) {
			return BadCode, ev
		}
		k := Key{ev.Scan, ev.Extended()}
		if err := a.inj.Key(ev.Scan, ev.Extended(), ev.Down); err != nil {
			return a.failed(err), ev
		}
		if ev.Down {
			a.held[k] = now
		} else {
			delete(a.held, k)
		}
		return Applied, ev
	case KindText:
		if err := a.inj.Text(ev.Units); err != nil {
			return a.failed(err), ev
		}
		return Applied, ev
	}
	// pointer kinds
	if ev.Gen != a.gen {
		return StaleGen, ev
	}
	out, virt, ok := a.inj.Geometry()
	if !ok {
		return NotDPIAware, ev
	}
	nx, ny, ok := Absolute(ev.X, ev.Y, a.picW, a.picH, out, virt)
	if !ok {
		return OutOfPicture, ev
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
		return a.failed(e), ev
	}
	return Applied, ev
}

// failed: what an injector error means. Nothing inserted because the input
// desktop changed = SecureDesktop (it was never typed into). Anything else is
// InjectFailed, with "n of m" kept when part of the call was inserted.
func (a *Applier) failed(err error) Result {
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
func (a *Applier) checkDesktop() string {
	if a.inj == nil {
		return ""
	}
	d := a.inj.Desktop()
	if d != a.desk {
		// The injector is still attached to the OLD desktop (Desktop only
		// reads), so these key-ups go where the keys went down; if the old
		// desktop no longer takes input, Deliver sends nothing to the new one.
		a.releaseAll(ReasonDesktopChange)
		a.desk = d
		a.gen++
		if a.gen == 0 {
			a.gen = 1
		}
	}
	return d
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
			_ = a.inj.Key(k.Scan, k.Ext, false)
			delete(a.held, k)
			a.notes = append(a.notes, ReleaseAck(ReasonHeld30s, &k))
		}
	}
	g := a.gen
	a.checkDesktop()
	return g != a.gen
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
		_ = a.inj.Key(k.Scan, k.Ext, false)
		delete(a.held, k)
		n++
	}
	for b := byte(BtnLeft); b <= BtnX2; b++ {
		if a.buttons[b] {
			_ = a.inj.Button(b, false, false, 0, 0)
			delete(a.buttons, b)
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
