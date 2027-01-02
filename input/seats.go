// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import "time"

// Several people on one PC. The PC decides, here and nowhere else, whose input
// goes in when two of them work at the same time.
//
// With one person nothing in this file changes anything, except rule 12 (a
// mouse button nobody speaks for). A number in brackets, here
// and in the tests, only tells the rules apart; each is explained where it is kept.
//
// "Works" means: typed, clicked, moved or turned the wheel.
const (
	// KeyWait (3): keys and text wait this long for somebody else's Ctrl,
	// Shift, Alt, Windows key or mouse button; then they are busy.
	KeyWait = time.Second
	// PauseMost (3): so much of the time that this PC itself stood still is not
	// counted as waiting.
	PauseMost = 2 * time.Second
	// PointerOwn (6): the pointer belongs this long to whoever used it last.
	PointerOwn = 300 * time.Millisecond
	// MemberStill (8, 9): a guest's pointer and shortcuts wait until every
	// member has done nothing for this long.
	MemberStill = time.Second
	// DeadHolder (13): somebody waits for a key or button whose holder has
	// said nothing for this long: it is let go.
	DeadHolder = 5 * time.Second
	// ButtonLimit (12): a mouse button is let go when its person has said
	// nothing at all for this long. Also with one person.
	ButtonLimit = 30 * time.Second
	// SASGap (16): Ctrl+Alt+Del once in this time, for all together.
	SASGap = 5 * time.Second
	// PasteWait (18): after one person's paste the clipboard is theirs until
	// their Ctrl+V has gone in, and no longer than this.
	PasteWait = 2 * time.Second
	// PasteWork (18): the most the clipboard is kept for a paste whose text is
	// still on its way onto it (PasteDone never came).
	PasteWork = 10 * time.Second
	// PasteFilesWork: the same for files, a picture or a long text, which the PC may still have to unpack.
	PasteFilesWork = 30 * time.Second
)

// Waits is not an answer and never leaves the PC: the message is kept behind
// somebody else's key (Waiting, TakeWaiting give its answer later).
const Waits Result = 255

// person: what the rules remember of one of them.
type person struct {
	lastSeq   uint64          // the number of their last message on the ordered channel (LastSeq)
	heard     time.Time       // their last message that was really theirs (key and number right)
	queue     []waiting       // what waits, in the order it came
	refused   map[Key]Result  // keys that are down at their end and not on this PC, with the answer their key-up gets
	unpressed map[byte]Result // the same for mouse buttons
	foreign   uint64          // how often somebody else touched the clipboard
	acts      uint64          // how often somebody else worked, came or went (OthersActs)
	own       uint64          // how often this person did something that may paste or copy (OwnActs)
	othersAt  time.Time       // when somebody else last pressed or let go of something, sent a text or left (OthersWithin)
	deskMoved bool            // another person's message found the desktop changed
}

// crowd: what they remember of the PC.
type crowd struct {
	owner    *Applier  // who used the pointer last
	ownedAt  time.Time // and when
	memberAt time.Time // when a member last worked
	sasAt    time.Time
	typist   *Applier // whose text went into Windows last
	paste    *Applier // whose text is on its way to their Ctrl+V
	pasteEnd time.Time
}

type waiting struct {
	seq     uint64
	ev      Event
	at      time.Time
	came    time.Time     // when the message came to the PC
	paused  time.Duration // of that this PC stood still (StoodStill)
	gone    bool          // cancelled: answered busy, never applied
	dropped bool          // ... by DropWaiting: its key may still be down at their end
}

// ---- who is there ----

// Join: somebody more, on the same picture. On Windows' secure screen, or in
// the first second after a change of it, they begin in the hold like everybody.
func (a *Applier) Join(session [16]byte, key []byte, rights byte, expiry func() time.Time, now time.Time) *Applier {
	a.look(now)
	n := a.Desk.seat(session, key, rights, expiry)
	n.acted()
	if n.holds() && n.inj != nil && (n.desk != "Default" || n.Settling(now)) {
		n.needClick, n.holdMoved = true, true
	}
	return n
}

// look follows the desktop for whoever is still there to follow it.
func (a *Applier) look(now time.Time) {
	for _, s := range a.seats {
		if !s.stopped {
			s.checkDesktop(now)
			return
		}
	}
}

// Leave: this person is gone: what they held comes up, and nobody waits for them.
func (a *Applier) Leave() {
	if !a.stopped {
		a.Stop()
	}
	a.acted()
	a.handsAt(time.Now())
	d := a.Desk
	for i, s := range d.seats {
		if s == a {
			d.seats = append(append([]*Applier{}, d.seats[:i]...), d.seats[i+1:]...)
			break
		}
	}
	if d.owner == a {
		d.owner = nil
	}
	if d.paste == a {
		d.paste = nil
	}
}

// Arm gives the desk its injector: the first person only watched, and now
// somebody comes who may type.
func (a *Applier) Arm(inj Injector, now time.Time) {
	if a.inj != nil || inj == nil {
		return
	}
	a.inj, a.desk, a.fresh = inj, inj.Desktop(), true
	a.changedAt, a.picWait = time.Time{}, false // a desk with no injector had no desktop, and that looked like a hold
	for _, s := range a.seats {
		s.needClick, s.holdMoved = false, false
	}
	a.Begin(now)
}

// Armed: there is an injector.
func (a *Applier) Armed() bool { return a.inj != nil }

func (a *Applier) guest() bool { return a.rights&RightGuest != 0 }

// several: the rules between people run.
func (a *Applier) several() bool { return len(a.seats) > 1 }

// guestMay (17): the kinds a guest may have at all; which of them this one has, the other words of the grant
// say (right). ⛔ Not KindLock: a guest types on the lock screen, and never puts it up.
func guestMay(kind byte) bool {
	switch kind {
	case KindKey, KindText, KindMove, KindButton, KindWheel, KindRelease, KindSAS, KindClipPut, KindClipGet, KindOutput:
		return true
	}
	return false
}

// memberIn: somebody who came in without a share link is on the picture, also one who only watches.
func (a *Applier) memberIn() bool {
	for _, s := range a.seats {
		if !s.guest() {
			return true
		}
	}
	return false
}

// OthersHold: somebody else holds a key or a mouse button down.
func (a *Applier) OthersHold() bool {
	for _, s := range a.seats {
		if s != a && s.Held() > 0 {
			return true
		}
	}
	return false
}

// ---- keys ----

const (
	scanCtrl, scanShiftL, scanShiftR, scanAlt, scanWinL, scanWinR = 0x1D, 0x2A, 0x36, 0x38, 0x5B, 0x5C
	scanC, scanX, scanV, scanInsert, scanDelete                   = 0x2E, 0x2D, 0x2F, 0x52, 0x53
)

func isShift(k Key) bool { return !k.Ext && (k.Scan == scanShiftL || k.Scan == scanShiftR) }

// isCommand: Ctrl, Alt (AltGr is one) or a Windows key: with one of them down a
// letter is not a letter.
func isCommand(k Key) bool {
	return k.Scan == scanCtrl || k.Scan == scanAlt || (k.Ext && (k.Scan == scanWinL || k.Scan == scanWinR))
}

func isModifier(k Key) bool { return isShift(k) || isCommand(k) }

// disturbs (9): a key that may do something else to a member's half typed word than put a character in it: it moves
// their caret, deletes, sends off or leaves what they type, or changes every key behind it. That is every key but
// the ones that write (letters, digits and the signs beside them, which are letters or accents on other layouts:
// the Greek tonos is on Semicolon), Space, Backspace and Shift. The number pad's digits are arrows without NumLock.
func disturbs(k Key) bool { return !isModifier(k) && !writes(k) }

func writes(k Key) bool {
	switch s := k.Scan; {
	case k.Ext:
		return false
	case s >= 0x02 && s <= 0x0E, s >= 0x10 && s <= 0x1B, s >= 0x1E && s <= 0x29, s >= 0x2B && s <= 0x35: // the four rows, Backspace
		return true
	default:
		return s == 0x39 || s == 0x56 || s == 0x73 || s == 0x7D // Space, IntlBackslash, IntlRo, IntlYen
	}
}

// disturbsAsText: a text with a line end or a tab in it is an Enter or a Tab as well. Unicode's own line ends and
// Delete too.
func disturbsAsText(units []uint16) bool {
	for _, u := range units {
		if u < 0x20 || u == 0x7F || u == 0x85 || u == 0x2028 || u == 0x2029 {
			return true
		}
	}
	return false
}

func (a *Applier) holding(is func(Key) bool) bool {
	for k := range a.held {
		if is(k) {
			return true
		}
	}
	return false
}

// blocks: what this person holds changes what the others' input would mean.
func (a *Applier) blocks() bool { return len(a.buttons) > 0 || a.holding(isModifier) }

// up: the key comes up on the PC, unless somebody else holds the same one (11).
func (a *Applier) up(k Key) {
	delete(a.held, k)
	if !a.heldByOther(k) {
		_ = a.inj.Key(k.Scan, k.Ext, false)
	}
	if !copies(k) {
		a.cameUp()
	}
}

// cameUp: a button, or a key that is none of a copy's own, came up without a message for it: their page, the server, a
// silence or another person let go of it. To a program that is the same as a hand that lets go: the end of a click on X
// closes it, and Space presses a button as it comes up.
func (a *Applier) cameUp() {
	a.own++
	a.acted()
	a.handsAt(time.Now())
}

// copies: the keys that a copy is made of, Ctrl with C or X.
func copies(k Key) bool { return k.Scan == scanCtrl || !k.Ext && (k.Scan == scanC || k.Scan == scanX) }

func (a *Applier) heldByOther(k Key) bool {
	for _, s := range a.seats {
		if _, is := s.held[k]; is && s != a {
			return true
		}
	}
	return false
}

// takeAway: everything this person holds comes up because of somebody else (7,
// 13). Their own key-up is still to come, and until it does what they type is
// not what they mean (10).
func (a *Applier) takeAway() {
	for k := range a.held {
		a.refuse(k, Applied) // its key-up finds the key up, as it asked
	}
	for b := range a.buttons {
		a.refuseButton(b, Applied)
	}
	a.releaseAll(ReasonOtherPerson)
}

func (a *Applier) refuse(k Key, answer Result) {
	if a.refused == nil {
		a.refused = map[Key]Result{}
	}
	a.refused[k] = answer
}

// answered: a key-down with several people on the PC. Any refusal counts for
// rule 10, not only a busy one: also one whose wait in the injector was cut
// (Stopped), or the A of a guest's Ctrl+A would arrive as a letter.
//
// And a key or a button that came up at their end is refused no longer, whatever
// turned its key-up away (a secure desktop, a hold): they could never click again.
func (a *Applier) answered(ev Event, res Result) Result {
	if !ev.Down && res != Waits {
		switch ev.Kind {
		case KindKey:
			delete(a.refused, Key{ev.Scan, ev.Extended()})
		case KindButton:
			delete(a.unpressed, ev.Button)
		}
	}
	if a.several() && ev.Kind == KindKey && ev.Down && res != Applied && res != Waits {
		if k := (Key{ev.Scan, ev.Extended()}); isModifier(k) {
			a.refuse(k, Busy)
		}
	}
	return res
}

func (a *Applier) refuseButton(b byte, answer Result) {
	if a.unpressed == nil {
		a.unpressed = map[byte]Result{}
	}
	a.unpressed[b] = answer
}

// muted (10): a Ctrl, Shift, Alt or Windows key is down at their end and not here.
func (a *Applier) muted() bool {
	for k := range a.refused {
		if isModifier(k) {
			return true
		}
	}
	return false
}

// forget: the page let go of everything, or the person's input ended: nothing
// that waited goes in any more.
func (a *Applier) forget() {
	for i := range a.queue {
		a.queue[i].gone = true
	}
	a.refused, a.unpressed = nil, nil
}

// DropWaiting: nothing may be sent to this PC now, so what waits here is refused. What they hold is left alone.
func (a *Applier) DropWaiting() {
	for i := range a.queue {
		a.queue[i].gone, a.queue[i].dropped = true, true
	}
}

// LetGo: the PC or the server lets go of what this person holds, for this reason;
// what they typed before it and still waits goes in no more. They go on.
func (a *Applier) LetGo(reason byte) {
	a.releaseAll(reason)
	a.forget()
}

// carrier: an injector that keeps the end of a text for the next one (half a character, a CR whose LF may follow).
type carrier interface{ OtherPerson() }

// typesNow: this person's text goes into Windows now. What another one's ended with is not for it.
func (a *Applier) typesNow() {
	if a.typist != nil && a.typist != a {
		if c, ok := a.inj.(carrier); ok {
			c.OtherPerson()
		}
	}
	a.typist = a
}

// ---- the rules ----

// works: typed, clicked, moved or turned the wheel. A key that comes up is the
// end of something and counts for nothing.
func works(ev Event) bool {
	switch ev.Kind {
	case KindKey:
		return ev.Down
	case KindText, KindMove, KindButton, KindWheel:
		return true
	}
	return false
}

func (a *Applier) arrived(ev Event, now time.Time) {
	a.did(ev)
	if works(ev) && !a.guest() {
		a.memberAt = now
	}
	a.seen(ev, now)
}

// seen: what the others' counts are told of a message.
func (a *Applier) seen(ev Event, now time.Time) {
	if works(ev) || ev.Kind == KindKey { // a key that comes up too: Space presses a button then
		a.acted()
	}
	switch ev.Kind {
	case KindKey, KindButton, KindText, KindClipPut, KindClipFiles: // not the mouse's moves, nor the wheel: they copy nothing
		a.handsAt(now)
	}
}

func (a *Applier) handsAt(now time.Time) {
	for _, s := range a.seats {
		if s != a {
			s.othersAt = now
		}
	}
}

// OthersWithin: somebody else pressed or let go of a key or a button, sent a text or left within the time d before now.
// What they copied in a slow program may only land after this person's own copy key.
func (a *Applier) OthersWithin(d time.Duration, now time.Time) bool {
	return !a.othersAt.IsZero() && now.Sub(a.othersAt) <= d
}

// acted: this person did something, came or left. Everybody else's OthersActs moves.
func (a *Applier) acted() {
	for _, s := range a.seats {
		if s != a {
			s.acts++
		}
	}
}

// OthersActs counts what everybody else on the picture did, the mouse's moves too, and who came and left. The
// same number at a guest's copy key and when the clipboard was read: nobody else can have copied in between (the
// person at the PC itself apart, whose keys we do not see).
func (a *Applier) OthersActs() uint64 { return a.acts }

// did counts for OwnActs: a key down or up, a mouse button down or up, a turn of the wheel, a text, a paste. Not the mouse's
// moves, not a Ctrl, C or X that comes up, and not the repeats of a Ctrl, C or X that this PC itself holds down for them:
// whoever copies slowly did nothing else. ⛔ The page's word that a key is a repeat is not enough: Windows gets a key-down
// all the same, and an X alone may be Exit in an open menu. What comes up without a message is counted by cameUp.
func (a *Applier) did(ev Event) {
	switch ev.Kind {
	case KindKey:
		k := Key{ev.Scan, ev.Extended()}
		if !copies(k) || ev.Down && !a.repeats(k, ev.Flags) {
			a.own++
		}
	case KindText, KindButton, KindWheel, KindClipPut, KindClipFiles:
		a.own++
	}
}

// repeats: k is down on this PC by this person and goes down once more, and for a C or an X their Ctrl is down as well.
func (a *Applier) repeats(k Key, flags byte) bool {
	_, down := a.held[k]
	return flags&FlagRepeat != 0 && down && (k.Scan == scanCtrl || a.HoldsCtrl())
}

// OwnActs: the same number at a guest's copy key and when the clipboard was read: they themselves did nothing in
// between that could make a program deliver what somebody else copied before.
func (a *Applier) OwnActs() uint64 { return a.own }

// Alone: nobody else is on the picture.
func (a *Applier) Alone() bool { return !a.several() }

// Guest: this person came in with a share link.
func (a *Applier) Guest() bool { return a.guest() }

// HoldsCtrl: a Ctrl of this person's own is down on the PC, and no Alt (AltGr is both).
func (a *Applier) HoldsCtrl() bool {
	return a.holding(func(k Key) bool { return k.Scan == scanCtrl }) && !a.holding(func(k Key) bool { return k.Scan == scanAlt })
}

// CopiesByKeys: this key-down is a copy or a cut by this person's own keys: Ctrl with C, X or Insert, Shift with Delete.
func (a *Applier) CopiesByKeys(ev Event) bool {
	if ev.Kind != KindKey || !ev.KeyDown() {
		return false
	}
	switch (Key{ev.Scan, ev.Extended()}) {
	case Key{scanC, false}, Key{scanX, false}, Key{scanInsert, true}:
		return a.HoldsCtrl()
	case Key{scanDelete, true}:
		return a.holding(isShift) && !a.holding(isCommand)
	}
	return false
}

// membersWork (8, 9): some member did something within MemberStill.
func (a *Applier) membersWork(now time.Time) bool {
	return !a.memberAt.IsZero() && now.Sub(a.memberAt) < MemberStill
}

// inTheWay: somebody else's modifier or mouse button is down and stays down.
// clear: those that need not be waited for are let go first (7, 13).
func (a *Applier) inTheWay(ev Event, now time.Time, clear bool) (key, button bool) {
	for _, s := range a.seats {
		if s == a || !s.blocks() {
			continue
		}
		if (s.guest() && !a.guest() && works(ev)) || now.Sub(s.heard) >= DeadHolder {
			if clear {
				s.takeAway()
			}
			continue
		}
		key, button = true, button || len(s.buttons) > 0
	}
	return key, button
}

// others: what other people on the PC mean for this message. stop: res is its
// answer (or Waits) and nothing reaches Windows.
func (a *Applier) others(ev Event, now time.Time) (res Result, stop bool) {
	if !a.several() && len(a.refused) == 0 && len(a.unpressed) == 0 && len(a.queue) == 0 { // the holder may just have left
		return 0, false
	}
	k := Key{ev.Scan, ev.Extended()}
	switch ev.Kind {
	case KindKey:
		if !ev.Down {
			return a.keyUp(k)
		}
		if ev.Flags&FlagRepeat == 0 {
			delete(a.refused, k) // pressed anew: judged anew
		}
		if a.muted() || (a.several() && a.guest() && a.membersWork(now) && (isCommand(k) || disturbs(k) || a.holding(isCommand))) {
			a.refuse(k, Busy)
			return Busy, true
		}
	case KindText:
		if a.muted() || (a.several() && a.guest() && a.membersWork(now) && disturbsAsText(ev.Units)) {
			return Busy, true
		}
	case KindButton:
		if !ev.Down {
			return a.buttonUp(ev.Button)
		}
		delete(a.unpressed, ev.Button)
		if a.outOfTurn() {
			return a.busy(ev), true
		}
	case KindWheel:
		if a.outOfTurn() {
			return Busy, true
		}
	}
	if !a.several() {
		return 0, false
	}
	if a.guest() && a.membersWork(now) {
		switch ev.Kind {
		case KindMove, KindButton, KindWheel:
			return a.busy(ev), true // 8
		case KindSAS, KindClipPut: // it takes the screen, or what the member just copied, from under their hands
			return Busy, true
		}
	}
	blocked, dragged := false, false
	if works(ev) {
		blocked, dragged = a.inTheWay(ev, now, true)
	}
	switch ev.Kind {
	case KindKey, KindText:
		if blocked {
			return Waits, true // 3
		}
	case KindButton, KindWheel:
		if blocked {
			return a.busy(ev), true // 4
		}
	case KindMove:
		if dragged || (a.owner != nil && a.owner != a && now.Sub(a.ownedAt) < PointerOwn && !(a.owner.guest() && !a.guest())) {
			return Busy, true // 5, 6
		}
	case KindSAS:
		if !a.sasAt.IsZero() && now.Sub(a.sasAt) < SASGap {
			return Busy, true // 16
		}
	case KindClipPut, KindClipFiles:
		if a.paste != nil && a.paste != a && now.Before(a.pasteEnd) {
			return Busy, true // 18
		}
	}
	return 0, false
}

// outOfTurn (4, 10): a click or a turn of the wheel now would come without the
// Ctrl or Shift it was made with, or before what this person typed before it.
func (a *Applier) outOfTurn() bool { return a.muted() || len(a.queue) > 0 }

func (a *Applier) busy(ev Event) Result {
	if ev.Kind == KindButton {
		a.refuseButton(ev.Button, Busy)
	}
	return Busy
}

// keyUp (2): of a key they hold: it goes in, at once. Otherwise nothing of
// theirs is down here, and a key somebody else holds stays down (11).
func (a *Applier) keyUp(k Key) (Result, bool) {
	if _, is := a.held[k]; is {
		if a.heldByOther(k) {
			delete(a.held, k)
			return Applied, true
		}
		return 0, false
	}
	if res, is := a.refused[k]; is {
		delete(a.refused, k)
		return res, true
	}
	return Applied, a.heldByOther(k)
}

func (a *Applier) buttonUp(b byte) (Result, bool) {
	if a.buttons[b] {
		return 0, false
	}
	if res, is := a.unpressed[b]; is {
		delete(a.unpressed, b)
		return res, true
	}
	return Applied, a.several()
}

// ---- waiting (3) ----

// behind: what this person sent before still waits, so this waits behind it.
// Not the key-up or button-up of something they hold (2), and nothing that has a
// place of its own on the picture: that is busy at once (outOfTurn) and never kept (4).
func (a *Applier) behind(ev Event) bool {
	if len(a.queue) == 0 {
		return false
	}
	switch ev.Kind {
	case KindMove, KindButton, KindWheel:
		return false
	case KindKey:
		k := Key{ev.Scan, ev.Extended()}
		if _, is := a.held[k]; is && !ev.Down {
			for i := range a.queue { // its repeats must not press it again after this
				if q := &a.queue[i]; q.ev.Kind == KindKey && q.ev.Down && (Key{q.ev.Scan, q.ev.Extended()}) == k {
					q.gone = true
				}
			}
			return false
		}
	}
	return true
}

func (a *Applier) wait(seq uint64, ev Event, now, came time.Time) Result {
	a.queue = append(a.queue, waiting{seq: seq, ev: ev, at: now, came: came})
	return Waits
}

// Waiting: the first message that waits can be answered now (it goes in, or its
// time is over). ev is what it would do.
func (a *Applier) Waiting(now time.Time) (ev Event, ready bool) {
	if len(a.queue) == 0 {
		return Event{}, false
	}
	q := a.queue[0]
	if q.gone || a.stopped || now.Sub(q.at)-q.paused >= KeyWait {
		return q.ev, true
	}
	blocked, _ := a.inTheWay(q.ev, now, false)
	return q.ev, !blocked
}

// StoodStill: this PC did nothing for the time d that ends now. What waits is not charged
// for it: the key-up it waits for could not come in. Not without end (PauseMost), so that a
// PC that is always slow answers at last. It says whether anything waited.
func (a *Applier) StoodStill(d time.Duration, now time.Time) bool {
	for i := range a.queue {
		q := &a.queue[i]
		q.paused = min(q.paused+min(d, now.Sub(q.at)), PauseMost)
	}
	return len(a.queue) > 0
}

// Waited: the PC's one injector stood in a wait for w until now (input.Waiter), and everybody's messages stood
// behind it. It counts for nobody: not as silence, not as waiting, not as time since a member worked. A key held
// 30 s without a repeat is judged so too, but only with several people: alone it is as it always was. A key that
// went down in that time, the one the wait was for, counts from then already (do).
func (a *Applier) Waited(w time.Duration, until time.Time) {
	if w <= 0 {
		return
	}
	began := until.Add(-w)
	on := func(t *time.Time) {
		if !t.IsZero() {
			*t = t.Add(w)
		}
	}
	for _, s := range a.seats {
		on(&s.heard)
		for i := range s.queue {
			on(&s.queue[i].at)
		}
		if a.several() {
			for k, t := range s.held {
				if !t.After(began) {
					s.held[k] = t.Add(w)
				}
			}
		}
	}
	for _, s := range a.seats {
		on(&s.othersAt)
	}
	on(&a.memberAt)
	on(&a.ownedAt)
	on(&a.pasteEnd)
}

// Cut: this person's release with the number to ended a wait for a Ctrl of theirs: the presses that wait here and
// were sent before that release go in no more. Text does.
func (a *Applier) Cut(to uint64) {
	for i := range a.queue {
		if q := &a.queue[i]; q.seq < to && q.ev.Kind == KindKey && q.ev.Down {
			q.gone = true
		}
	}
}

// LastSeq: the number of the newest message on the ordered channel that the applier has judged or keeps waiting.
func (a *Applier) LastSeq() uint64 { return a.lastSeq }

// TakeWaiting answers that first message. Only after Waiting said ready.
func (a *Applier) TakeWaiting(now time.Time) (seq uint64, res Result, ev Event) {
	q := a.queue[0]
	a.queue = a.queue[1:]
	a.partial, a.onSecure, a.onDesk = [2]int{}, false, false
	if !q.gone {
		a.did(q.ev) // it goes in only now
		a.seen(q.ev, now)
	}
	switch {
	case a.stopped:
		res = Stopped
	case q.gone:
		res = Busy
		if q.dropped {
			a.answered(q.ev, res)
		}
	default:
		if a.expiry != nil && now.After(a.expiry()) {
			a.releaseAll(ReasonGrantExpired)
			res = Expired
		} else if res = a.answered(q.ev, a.do(q.ev, now, q.came)); res == Waits { // it waited long enough
			res = Busy
			if q.ev.Kind == KindKey && q.ev.Down {
				a.refuse(Key{q.ev.Scan, q.ev.Extended()}, Busy)
			}
		}
	}
	a.text.see(q.ev, res, q.came)
	a.count(res, q.ev)
	return q.seq, res, q.ev
}

// OldestWaiting: the number of the first message that waits, 0 = none. Answers
// to later ones are kept back until it is answered: they go out in order.
func (a *Applier) OldestWaiting() uint64 {
	if len(a.queue) == 0 {
		return 0
	}
	return a.queue[0].seq
}

// ---- the clipboard and Ctrl+Alt+Del ----

func (a *Applier) asked(kind byte, now time.Time) {
	switch kind {
	case KindSAS:
		a.sasAt = now
	case KindClipPut, KindClipFiles:
		a.paste, a.pasteEnd = a, now.Add(PasteWork)
		if kind == KindClipFiles {
			a.pasteEnd = now.Add(PasteFilesWork)
		}
		a.touched()
	}
}

// PasteDone: this person's text is on the PC's clipboard (or could not be put there).
func (a *Applier) PasteDone(ok bool, now time.Time) {
	if a.paste != a {
		return
	}
	if a.pasteEnd = now.Add(PasteWait); !ok {
		a.paste = nil
	}
}

// pressed: a key went in or came up.
func (a *Applier) pressed(k Key, down bool, now time.Time) {
	if !down {
		return
	}
	ctrl := a.holding(func(k Key) bool { return k.Scan == scanCtrl })
	shift := a.holding(isShift)
	insert, del := k.Ext && k.Scan == scanInsert, k.Ext && k.Scan == scanDelete
	switch {
	case ctrl && !k.Ext && k.Scan == scanV, shift && insert:
		if a.paste == a {
			a.paste = nil
		}
	case ctrl && ((!k.Ext && (k.Scan == scanC || k.Scan == scanX)) || insert), shift && del:
		a.touched()
	}
}

func (a *Applier) touched() {
	for _, s := range a.seats {
		if s != a {
			s.foreign++
		}
	}
}

// Foreign counts how often somebody else pressed Ctrl+C or Ctrl+X or put text on
// the clipboard. Another number than at this person's own copy: what is on the
// clipboard now may not be theirs.
func (a *Applier) Foreign() uint64 { return a.foreign }
