// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/keyprobe"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// FieldProbe: what the focused element is, asked before a key or text is injected (keyprobe.Probe
// on Windows). It answers within its own limit, keyfield.NotKnown when it is not sure.
type FieldProbe interface {
	Field() keyfield.Field
}

// PCService is what the WORKER asks the SERVICE (session 0, LocalSystem) for:
// the notice and Ctrl+Alt+Del, which the worker may not do itself (the
// worker owns no window, and Ctrl+Alt+Del is the service's call),
// and the clipboard, which belongs to the signed-in user and is used
// only by a helper process the service starts WITH THE USER'S OWN TOKEN,
// never by SYSTEM. Windows: an anonymous pipe the service gave the
// worker at creation (package winsvc). Tests: a fake. nil: nothing of it.
type PCService interface {
	// SessionStart: the service checks the grant's signature itself and shows
	// the notice from what the GRANT says (the technician, the rights).
	// Returns a word: "shown", "no_user" (nobody signed in: nothing to show),
	// "failed".
	SessionStart(nonce [grant.NonceLen]byte, box [grant.BoxLen]byte, device string, wire []byte) string
	// SessionEnd: revoke = the session ended by a revoke.
	SessionEnd(revoke bool)
	// Renew: the service verifies a renew grant of the session it registered
	// and extends its own record, or ENDS it when the renew names other rights
	// (the service checks rights and expiry itself, not on
	// the worker's word).
	Renew(nonce [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) input.Result
	SAS() input.Result
	SASPolicy() string
	// Lock: the signed-in user's own process locks the PC (LockWorkStation).
	Lock() input.Result
	ClipPut(units []uint16) input.Result
	// ClipFiles: a paste that was uploaded whole goes on the clipboard (input.KindClipFiles).
	ClipFiles(what byte, paste, count uint32) input.Result
	// ClipGet: the text, and the clipboard's number, read while it was open (0: not known).
	ClipGet() ([]uint16, uint32, input.Result)
}

// grantState: the running session's grant, as renews change it.
type grantState struct {
	mu     sync.Mutex
	rights grant.Rights
	expiry time.Time
	skew   time.Duration
}

func (g *grantState) deadline() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expiry.Add(g.skew)
}

type inputCounters struct {
	Received  atomic.Uint64 // TypeInput frames
	Overflow  atomic.Uint64 // dropped: the input queue was full
	Releases  atomic.Uint64 // TypeRelease from the server
	Silences  atomic.Uint64 // times input stopped because the server said nothing for InputQuiet
	Late      atomic.Uint64 // messages refused because they may be from such a silence
	AcksSent  atomic.Uint64
	AcksLost  atomic.Uint64 // answers the control connection did not take (outbox.go)
	ClipBytes atomic.Uint64
	// Clipboard texts by how their request was answered, which the writer decides (outbox.go).
	TextsSent, TextsStopped atomic.Uint64
	HoldKeys                atomic.Uint64 // key frames asked when the hold went from wait to click
	// PictureLate: holds whose settle second ended before the capture handed out a picture of the
	// new desktop (the hold stayed wait longer)
	PictureLate atomic.Uint64
}

// InputStats: the session's input counters, in Stats.
type InputStats struct {
	Build    string            `json:"build"` // scancode | none
	Rights   string            `json:"rights"`
	Received uint64            `json:"received"`
	Overflow uint64            `json:"overflow"`
	Releases uint64            `json:"releases"`
	Silences uint64            `json:"silences,omitempty"`
	Late     uint64            `json:"late,omitempty"`
	AcksLost uint64            `json:"acks_lost,omitempty"`
	Moves    uint64            `json:"moves_applied"`
	Results  map[string]uint64 `json:"results"`
	Held     int               `json:"held_now"`
	Desktop  string            `json:"desktop"`
	Gen      uint16            `json:"gen"`
	// SecureApplied: messages applied on Windows' secure screen (keys, typed text, clicks, wheel
	// turns), so a session that signed somebody in or approved an elevation shows it.
	SecureApplied uint64 `json:"secure_applied"`
	// HoldKeyFrames: key frames asked because the hold went from "wait" to "click" (the page takes
	// the new picture only from a frame received after that note, so one must come even when the
	// secure screen does not change).
	HoldKeyFrames uint64 `json:"hold_key_frames"`
	// HoldPictureLate: holds that stayed "wait" past the settle second because the capture had not
	// yet handed out a picture of the new desktop (the worker's log says how long).
	HoldPictureLate uint64 `json:"hold_picture_late"`
	Notice          string `json:"notice"`
	SAS             string `json:"sas_policy"`
	Seats           int    `json:"seats,omitempty"` // people on the picture, when it is more than one
	// StoodStill: how often this PC did nothing for 100 ms or more while somebody's letter waited for
	// another one's key, and the longest of these times.
	StoodStill   uint64 `json:"stood_still,omitempty"`
	StoodStillMs int64  `json:"stood_still_max_ms,omitempty"`
}

type op struct {
	seq uint64
	ev  input.Event
	// A get with a copy key: changed = the clipboard changed after the PC
	// applied that key-down. A get with a copy key that did not change never
	// reaches the helper: nothing of the PC's clipboard is read or sent.
	changed bool
	// seen: the clipboard's number when changed was judged.
	seen uint32
	// acts: when it was asked. A guest's only (inSeat.guestGet).
	acts guestActs
	// line.silences when the request was taken: another number when its turn comes = not run.
	silences uint64
}

type opDone struct {
	kind    byte
	seq     uint64
	res     input.Result
	n       int
	units   []uint16
	copyKey uint64
	flags   byte
	acts    guestActs // op's
	seen    uint32    // op's
	clip    uint32    // the clipboard's number when it was read
}

// copyMark: a press of the technician's that this session applied, the clipboard's sequence number just before it went in,
// and when it went in by this PC's own clock. There are two of them (inSeat): the last copy or cut by keys, and the last other
// press that may copy, a mouse button or a key in a menu. One memory would lose the proof of a Ctrl+C to the click after it.
type copyMark struct {
	seq  uint64
	clip uint32
	at   time.Time
	// foreign: input.Applier.Foreign when it went in. Another number later: somebody else has copied since.
	foreign uint64
	// acts: when it went in (a guest's).
	acts guestActs
	// proven: the clipboard's number of what this key copied, and when that was known (copied.go). 0: not yet.
	proven   uint32
	provenAt time.Time
}

// copyProofAge: a get naming a copy key proves a copy only this long after that
// key went in, by this PC's clock (the page asks for about 2 s). A get that
// arrives later, however it was held on the way, answers "not changed": a copy
// the PC user makes later is never handed over as the technician's.
var copyProofAge = 3 * time.Second

// Scan codes (package input's table): C and X; Enter (the number pad's is the extended one) and Space, which choose in a
// menu and press a button; Insert and Delete, which copy with Ctrl and cut with Shift.
const scanC, scanX, scanEnter, scanSpace, scanInsert, scanDelete = 0x2E, 0x2D, 0x1C, 0x39, 0x52, 0x53

// mayCopyDown: m is a press that may copy (mayCopyPress), and this session's key authenticates it (a peek: nothing applied
// or counted). The clipboard's number is read before it goes in; which memory it belongs to is known after (remember).
func mayCopyDown(key []byte, session [16]byte, m []byte) bool {
	if ch, _ := input.Header(m); ch != input.ChanIn {
		return false
	}
	c, err := input.CheckPC(key, session, m)
	if err != nil {
		return false
	}
	ev, err := input.Decode(c.Body)
	return err == nil && mayCopyPress(ev)
}

// isCopyKey: a first key-down (not a repeat) of C or X.
func isCopyKey(ev input.Event) bool {
	return isFirstDown(ev) && !ev.Extended() && (ev.Scan == scanC || ev.Scan == scanX)
}

func isFirstDown(ev input.Event) bool {
	return ev.Kind == input.KindKey && ev.KeyDown() && ev.Flags&input.FlagRepeat == 0
}

func mayCopyPress(ev input.Event) bool {
	switch {
	case ev.Kind == input.KindButton:
		return ev.Down
	case !isFirstDown(ev):
		return false
	case ev.Extended():
		return ev.Scan == scanEnter || ev.Scan == scanInsert || ev.Scan == scanDelete
	}
	return isCopyKey(ev) || ev.Scan == scanEnter || ev.Scan == scanSpace
}

// copyChanged: did the clipboard change after the remembered press went
// down, for a get naming that press that arrives within copyProofAge of it.
// Unknown (no reader, a zero now, no time) is "no". A zero BEFORE the press is a number like any other: after a sign-in it is
// 0 until somebody copies for the first time. Where we may not read it, it is 0 then and now. is: the clipboard's number now.
func copyChanged(clipSeq func() uint32, mark copyMark, copyKey uint64, now time.Time) (changed bool, is uint32) {
	if clipSeq == nil || copyKey == 0 || mark.seq != copyKey || mark.at.IsZero() {
		return false, 0
	}
	if age := now.Sub(mark.at); age < 0 || age > copyProofAge {
		return false, 0
	}
	cur := clipSeq()
	return cur != 0 && cur != mark.clip, cur
}

// The input queue's places, each person's own. The loop can stand still for some seconds (input.Waiter, a slow
// program at the other end), and a queue that is full then must not lose what lets a key go. Moves are dropped
// first: there are many, and each click says its own place. The last places are for key-ups, button-ups and
// releases.
// queueAll holds far more than a person types and clicks in the longest wait (about 5 s, package inject).
const (
	queueAll   = 1024
	queueMoves = 64
	queueUps   = 48
)

// queued: a message that waits for the input loop, and when it came.
type queued struct {
	m    []byte
	came time.Time
}

// takeInput: the control reader hands this person's message to the input loop, and never waits for it. fresh
// false: it was typed blind during a silence, perhaps, or before the go: answered, never applied.
func (s *seat) takeInput(m []byte, fresh bool) {
	s.x.ic.Received.Add(1)
	ch := s.inputCh
	if !fresh {
		ch = s.lateCh
	}
	most := cap(ch) - queueUps
	switch c, _ := input.Header(m); {
	case c == input.ChanMove:
		most = queueMoves
	case letsGo(m):
		most = cap(ch)
	}
	if len(ch) >= most { // only this goroutine puts anything in
		s.x.ic.Overflow.Add(1)
		return
	}
	if fresh && s.isRelease(m) {
		_, seq := input.Header(m)
		s.pageLetGo.Store(seq) // before it is queued: a wait in the loop ends for it (input.Waiter)
	}
	ch <- queued{m, time.Now()}
}

// letsGo: m says it is a key-up, a button-up or a release. Not proven, it only gives it a place in the queue.
func letsGo(m []byte) bool {
	c, err := input.Split(m)
	if err != nil {
		return false
	}
	ev, err := input.Decode(c.Body)
	return err == nil && (ev.Kind == input.KindRelease || (ev.Kind == input.KindKey || ev.Kind == input.KindButton) && !ev.Down)
}

// isRelease: m is the page's release, and this session's key authenticates it. The control reader asks, and this
// person's end may be clearing the key at that moment (forgetKey).
func (s *seat) isRelease(m []byte) bool {
	if !letsGo(m) {
		return false
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	c, err := input.CheckPC(s.key, s.session, m)
	return err == nil && len(c.Body) > 0 && c.Body[0] == input.KindRelease
}

// inSeat: one person's half of the input loop. Everything in it is the loop's alone.
type inSeat struct {
	*seat
	app *input.Applier
	out *outbox
	// speaks: a session whose grant names no input right (a PLSG1 grant: view only) says NOTHING about input
	// to ingest: no input state, no acks, no clipboard text. Ingest asked for none and counts each
	// as input_unexpected; a view-only test
	// session logged exactly one, this loop's first state(true). The loop still runs
	// (nothing reaches it: ingest forwards no input for such a session, and what did would be
	// refused by the applier, whose rights byte has no input bit). Rights never change in a live
	// session (a renew with other rights ends it), so this is decided once.
	// Somebody who only watches and joins, or is a guest, gets the states and nothing else (hearsState).
	speaks  bool
	ops     chan op // bounded: a fifth waiting request is "busy"
	results chan opDone
	acks    []byte
	behind  []input.Ack // answers to what came after a message that still waits for somebody else's key
	last    pcctl.InputState
	probe   FieldProbe
	fields  keyprobe.Tracker
	mark    copyMark // the last copy or cut by keys
	press   copyMark // a member's last other press that may copy (remember)
	clipSeq func() uint32
	given   uint32 // the copy whose bytes this person may fetch (copied.go); 0: none
	locks   uint64 // how often a lock or a hold was seen (copied.go)
	// cutTo: a wait inside the injector ended because of this person's release with this number. The rest of
	// their shortcut that stands before it is refused too: without its Ctrl the A of a Ctrl+A is a letter.
	cutTo uint64
	// asked: what had the focus when a key or text of theirs began to wait for somebody else's key, by its number.
	// Who holds that key may click elsewhere before its turn comes.
	asked map[uint64]keyfield.Field
}

func (s *inSeat) says(typ byte) bool {
	return s.speaks || (s.hearsState() && (typ == pcctl.TypeHello || typ == pcctl.TypeInputState))
}

func (s *inSeat) flush() {
	if len(s.acks) == 0 || !s.speaks {
		s.acks = s.acks[:0]
		return
	}
	s.out.putAcks(s.acks)
	s.acks = s.acks[:0]
}

// answer: in the order of the messages' numbers. What came after one that waits is kept until that one is
// answered.
func (s *inSeat) answer(a input.Ack) {
	old := s.app.OldestWaiting()
	if (old != 0 && a.Seq > old) || (len(s.behind) > 0 && a.Seq > s.behind[0].Seq) {
		s.behind = append(s.behind, a)
		return
	}
	s.acks = input.AppendAck(s.acks, a)
}

func (s *inSeat) answerBehind() {
	old := s.app.OldestWaiting()
	for len(s.behind) > 0 && (old == 0 || s.behind[0].Seq < old) {
		s.acks = input.AppendAck(s.acks, s.behind[0])
		s.behind = s.behind[1:]
	}
}

func (s *inSeat) notes() {
	for _, n := range s.app.TakeNotes() {
		s.acks = input.AppendAck(s.acks, noteField(&s.fields, n))
	}
}

// refuse: a forwarded message answered "stopped" without being applied.
func (s *inSeat) refuse(m []byte) {
	ch, seq := input.Header(m)
	s.app.Counts[input.Stopped]++
	if ch == input.ChanIn && seq != 0 {
		s.answer(input.Ack{Ch: ch, Seq: seq, Result: input.Stopped})
	}
}

func (s *inSeat) late(m []byte) { s.x.ic.Late.Add(1); s.refuse(m) }

// drain: everything still queued is refused (it arrived before
// the release or the stop, and must not be applied after it), the requests that
// wait behind a slow one included.
func (s *inSeat) drain() {
	for {
		select {
		case q := <-s.inputCh:
			s.refuse(q.m)
		case q := <-s.lateCh:
			s.late(q.m)
		case o := <-s.ops:
			s.unasked(o.ev.Kind)
			s.app.Counts[input.Stopped]++
			s.answer(input.Ack{Ch: input.ChanIn, Seq: o.seq, Result: input.Stopped})
		default:
			return
		}
	}
}

// unasked: a request that passed the applier will not be carried out.
func (s *inSeat) unasked(kind byte) {
	if kind == input.KindClipPut || kind == input.KindClipFiles {
		s.app.PasteDone(false, time.Now())
	}
}

// work carries out the requests to the service, one at a time and away from the loop.
func (s *inSeat) work(poke func()) {
	for o := range s.ops {
		d := opDone{kind: o.ev.Kind, seq: o.seq, res: input.NotInThisBuild, acts: o.acts, seen: o.seen}
		if s.ctx.Err() != nil || s.x.line.silences(time.Now()) != o.silences {
			// It waited behind a slow one, and meanwhile the session ended (a revoke too) or the
			// server went silent, whether or not that silence is over by now: not run.
			d.res = input.Stopped
		} else if svc := s.svc; svc != nil {
			switch o.ev.Kind {
			case input.KindSAS:
				d.res = svc.SAS()
			case input.KindLock:
				d.res = svc.Lock()
			case input.KindClipPut:
				d.res = svc.ClipPut(o.ev.Units)
			case input.KindClipFiles:
				d.res = svc.ClipFiles(o.ev.What, o.ev.Paste, o.ev.Count)
			case input.KindClipGet:
				d.copyKey = o.ev.CopyKey
				if (o.ev.CopyKey != 0 || s.app.Guest()) && !o.changed {
					// Nothing proves the technician's copy key copied: the old
					// clipboard is not read, and the answer carries no text. A
					// guest needs the proof for every get (guestGet).
					d.res, d.units = input.Applied, []uint16{}
					break
				}
				if o.ev.CopyKey != 0 {
					d.flags = input.ClipChanged
				}
				d.units, d.clip, d.res = svc.ClipGet()
				d.n = len(d.units)
			}
		}
		select {
		case s.results <- d:
			poke()
		case <-s.ctx.Done():
		}
	}
}

func (s *inSeat) done(d opDone) {
	if d.kind == input.KindClipPut || d.kind == input.KindClipFiles {
		s.app.PasteDone(d.res == input.Applied, time.Now())
		s.press = copyMark{} // we changed the clipboard, not the program they pressed in
	}
	if d.kind == input.KindClipGet && s.app.Guest() && d.acts != s.actsNow() {
		// somebody did something, or came, while it was read: it may be theirs. The same answer whatever there was
		clear(d.units)
		if d.res == input.Applied || d.res == input.ClipTooLong {
			d.res = input.Applied
			d.units, d.n, d.flags, d.clip = []uint16{}, 0, 0, 0
		}
	}
	if d.kind == input.KindClipGet {
		s.proves(d, time.Now())
	}
	if d.res == input.Applied && d.units != nil {
		text := input.AppendClipText(s.key, s.session, d.seq, d.copyKey, d.flags, d.units)
		if s.out.putText(text, input.Ack{Ch: input.ChanIn, Seq: d.seq, Result: d.res, N: uint16(d.n)}) {
			return // the writer answers it
		}
		d.res, d.n = input.Busy, 0
	}
	s.app.Counts[d.res]++
	s.answer(input.Ack{Ch: input.ChanIn, Seq: d.seq, Result: d.res, N: uint16(d.n)})
}

// inLoop: what the input loop has once, for everybody on the picture.
type inLoop struct {
	x     *sess
	cfg   Config
	inj   input.Injector
	build string
	seats []*inSeat // never empty while the loop runs
	left  leftCounts
	turn  int
	awake time.Time // the last look at what waits
	still struct {
		n   uint64
		max time.Duration
	}

	// The hold after a change of the input desktop leaves "wait" only once the capture has handed
	// out a picture OF THE NEW DESKTOP (pictureOf): until then the encoder may still be sending the
	// old desktop's picture (Desktop Duplication not rebuilt yet on the new desktop: the capture
	// returns nothing and the last picture is sent again), and the page must not be asked for a
	// click on it.
	pw    *picWait
	okPic picSeen // taken before the last look that saw the input desktop unchanged

	picW, picH int // the picture clicks are mapped to now (it changes when the screen does)
	// More than one screen (screens.go): the capture's newest view, the RTP timestamp from which
	// the picture is of the shown screen and why, and the list as the state carries it. A session
	// whose source lists no screens says none; and until the shown screen changes for the first
	// time (asked or not) the applier is told nothing: clicks are mapped as they always were.
	scrV    screens.View
	scrTS   uint32
	scrWhy  uint8
	outText string
	scrSaid bool

	// The end of the settle time is told to the page when it happens, not at the next tick (a page
	// waiting for "not dropped" must not show a false line in between).
	settleAt time.Time
	settleT  *time.Timer
	settleC  <-chan time.Time

	silent bool
	again  <-chan time.Time // the state once more after a size change (nil: not armed)
	// A support session's service asks to let go before it ends this worker by force (Agent.LetGo).
	service <-chan struct{}
	mayHold bool
	// Whose message the injector has now, and its number: only their own release ends a wait in it (waitOver).
	// waited: since when it waits.
	now struct {
		s      *inSeat
		seq    uint64
		waited time.Time
	}
}

// leftCounts: what those who have left did, for the picture's statistics.
type leftCounts struct {
	counts        map[input.Result]uint64
	moves, secure uint64
}

// inputLoop owns the Appliers: every input message of the session goes
// through it, on this ONE goroutine. SAS and clipboard requests run on a
// second goroutine for each person, one at a time, so a slow helper never holds a key.
//
// Several people (seats.go): each has their own queue, and the loop takes one message from each in turn
// (rule 1). Whose input goes in when two work at once is package input's to say.
func (x *sess) inputLoop(w, h int, done chan<- struct{}) {
	defer close(done)
	one := x.first()
	l := &inLoop{x: x, cfg: x.a.cfg, build: "none", picW: w, picH: h, scrV: x.view0, scrWhy: uint8(screens.WhyStart), left: leftCounts{counts: map[input.Result]uint64{}}}
	if l.cfg.NewInjector != nil {
		l.build = "scancode"
		if one.inputRights() || one.hearsState() { // it also says which desktop Windows shows
			l.inject()
		}
	}
	app := input.NewApplier(one.session, one.key, byte(one.gs.rightsNow()), w, h, l.inj, one.gs.deadline)
	app.Full(x.full[0], x.full[1])
	app.AllowSecureDesktops(l.cfg.SecureDesktops...)
	l.begin(app, app.Begin) // a session that starts on the secure screen starts in the hold
	defer func() {
		// The injector's thread and its desktop handle (possibly the secure desktop's) end with
		// the session; Stop's key-ups went out before (the loop has ended).
		if c, ok := l.inj.(interface{ Close() }); ok {
			c.Close()
		}
	}()
	s0 := l.add(one, app)
	defer func() {
		if l.settleT != nil {
			l.settleT.Stop()
		}
	}()
	l.state(s0, true)
	l.watchSettle()
	fl := time.NewTicker(20 * time.Millisecond)
	defer fl.Stop()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	l.service, l.mayHold = x.a.holds.enter()
	if l.mayHold {
		defer func() {
			if l.mayHold {
				x.a.holds.leave() // the loop ends only after app.Stop
			}
		}()
	} else {
		app.Stop()
	}
	for {
		x.mayHold.Store(l.held() > 0)
		select {
		case <-x.ctx.Done():
			l.end()
			return
		case <-l.service:
			l.stopAll()
		case q := <-x.lateCh:
			if !l.has(s0) {
				continue
			}
			l.silence(time.Now()) // the keys are let go before the refusal is answered
			s0.late(q.m)
		case q := <-x.inputCh:
			if !l.has(s0) {
				continue // from before their end
			}
			l.message(s0, q)
			l.round(s0)
		case <-x.wake: // somebody else's message, a request that is done, or an end
			if x.ctx.Err() == nil {
				l.round(nil)
			}
		case r := <-x.joinCh:
			r.ok <- l.join(r.o)
		case r := <-x.copyCh: // the files worker, about a copy (copied.go)
			r.may <- l.copyMay(r.s, r.ask)
		case sz := <-x.resizeCh:
			l.resized(sz)
		case m := <-x.screenCh:
			l.shown(m)
		case m := <-x.listCh:
			// The list changed (or this is the session's first): the same screen at the same
			// place is in the picture, no generation moves.
			if listIsOld(l.scrV, m.v) {
				x.count(func(s *Stats) { s.ScreenOldLists++ })
				continue
			}
			if !l.scrSaid {
				// the frame the session's picture starts at (the first list), or, when that
				// word was overtaken by a newer list, a later frame of the same screen
				l.scrTS, l.scrSaid = m.ts, true
			}
			if !m.first {
				l.scrWhy = screens.WhyChanged
			}
			l.scrV = m.v
			if listed(l.scrV) {
				l.desk().SeeScreen(screenOf(l.scrV))
			}
			if t := screenText(l.scrV, l.scrTS, l.scrWhy, l.picW, l.picH); t != "" {
				l.outText = t
			}
			for _, s := range l.seats {
				l.state(s, false)
			}
		case <-l.again:
			// once more, in case the first note was dropped on the way: without it the page
			// never learns the size, sends no click, and so never hears a stale answer either
			l.again = nil
			for _, s := range l.seats {
				l.state(s, true)
			}
		case <-x.releaseCh:
			if l.has(s0) {
				l.release(s0)
			}
		case <-fl.C:
			now := time.Now()
			l.silence(now)
			l.waiting(now)
			l.checkPic(now)
			for _, s := range l.seats {
				s.flush()
			}
		case <-tk.C:
			now := time.Now()
			l.look(now, func() { l.tick(now) })
			for _, s := range l.seats {
				s.app.TakeHoldChange()
			}
			x.giveUpSwitch(l.desk(), now)
			l.tickState(now)
			l.watchSettle()
		case <-l.settleC:
			l.settleC = nil
			now := time.Now()
			l.look(now, func() { l.tick(now) })
			l.tickState(now)
		}
	}
}

// resized: the screen changed size and the session goes on: clicks map to the new size under a new generation,
// held buttons are let go (keys stay), and the page hears both at once.
func (l *inLoop) resized(sz [4]int) {
	if l.desk().ResizeOf(sz[0], sz[1], sz[2], sz[3]) {
		l.picW, l.picH = sz[0], sz[1]
		l.everyState()
		l.again = time.After(StateAgainAfterResize)
	}
}

// shown: the picture is of another screen from its next frame on (the capture loop waits here before it encodes
// it): the rectangle, the size and a new generation are taken as one step, and the page hears generation, size,
// list and the frame it starts at in ONE message.
func (l *inLoop) shown(m screenMsg) {
	// A list still waiting is of the screen before this one (the capture loop wrote it a frame earlier): it is
	// thrown away, never applied after this.
	select {
	case <-l.x.listCh:
	default:
	}
	l.scrV, l.scrTS, l.scrWhy, l.scrSaid = m.v, m.ts, m.why, true
	l.picW, l.picH = m.w, m.h
	l.desk().SetScreenOf(screenOf(m.v), m.w, m.h, m.fw, m.fh, time.Now())
	// No list that can be said for this generation: none is said, never the old one.
	l.outText = screenText(l.scrV, l.scrTS, l.scrWhy, l.picW, l.picH)
	l.everyState()
	l.again = time.After(StateAgainAfterResize)
	close(m.done)
}

// ---- a wait inside the injector (input.Waiter) ----
//
// It holds the one loop, so everybody waits with the one whose key it is. Their own letting go ends it, and so
// does what ends the picture's input. Another person's end or release does not: that would cost this one their
// shortcut. What that other person holds comes up in the middle of the wait instead.

// waitOver: the session or the input of the one whose key waits is ending, or nothing may be applied now.
func (l *inLoop) waitOver() bool {
	now := time.Now()
	if l.now.waited.IsZero() {
		l.now.waited = now
	}
	x := l.x
	if x.ctx.Err() != nil || isClosed(l.service) || x.line.silent(now) || l.cfg.HasConsole != nil && !l.cfg.HasConsole() {
		return true
	}
	if s := l.now.s; s != nil && (s.ends() || now.After(s.gs.deadline()) || s.guest() && now.Sub(l.now.waited) >= guestHolds && l.memberWaits()) {
		return true
	}
	for _, s := range l.seats {
		if s != l.now.s {
			s.flush() // what was answered before the wait does not stand behind it
		}
		if s != l.now.s && s.app.Held() > 0 && (s.ends() || s.pageLetGo.Load() > s.app.LastSeq()) {
			s.app.LetGo(input.ReasonServerRelease) // the rest of it in their own turn
		}
	}
	// Another screen, or another size of it, does not end the wait: it is taken in the middle of it (this is the
	// loop's own goroutine). The capture loop stands still until its screen is taken, and a wait that ended here
	// would cost the technician the shortcut. The key that waits has no place on a screen.
	select {
	case m := <-x.screenCh:
		l.shown(m)
	case sz := <-x.resizeCh:
		l.resized(sz)
	default:
	}
	return false
}

// guestHolds: so long a guest's wait may hold a member up. Not at once: a wait that is over in a moment would cost
// the guest their text for each move of a member's mouse.
const guestHolds = 100 * time.Millisecond

// memberWaits: a member's message stands behind the wait. A guest does not hold a member up: the guest's key is
// refused instead (input's answered: with a Ctrl, Shift or Alt what follows it is refused too).
func (l *inLoop) memberWaits() bool {
	for _, s := range l.seats {
		if !s.guest() && len(s.inputCh) > 0 {
			return true
		}
	}
	return false
}

// waitCut: the release of the page whose key waits stands behind it.
func (l *inLoop) waitCut() bool { return l.now.s != nil && l.now.s.pageLetGo.Load() > l.now.seq }

// ends: something of the server's waits for this person's turn after which nothing they sent before goes in.
func (s *inSeat) ends() bool { return s.ctx.Err() != nil || len(s.releaseCh) > 0 || len(s.letGoCh) > 0 }

// into: f hands this person's message to the applier. The time of a wait in it is nobody's silence and nobody's
// waiting: everybody's messages stood behind it.
func (l *inLoop) into(s *inSeat, seq uint64, f func()) {
	l.now.s, l.now.seq, l.now.waited = s, seq, time.Time{}
	f()
	if at := l.now.waited; !at.IsZero() {
		end := time.Now()
		s.app.Waited(end.Sub(at), end)
		l.awake = end
	}
	l.now.s = nil
}

// inject: the picture's one injector, made when the first person comes who may use input.
func (l *inLoop) inject() {
	var err error
	if l.inj, err = l.cfg.NewInjector(); err != nil {
		l.x.a.logf("input: no injector: %v", err)
		l.inj = nil
	}
	if w, ok := l.inj.(input.Waiter); ok {
		w.WaitsUntil(l.waitOver, l.waitCut) // so that nothing which lets go stands behind a wait
	}
}

// begin: the first look at the input desktop.
func (l *inLoop) begin(app *input.Applier, first func(time.Time)) {
	l.pw = nil
	l.okPic = l.x.pictureNow()
	began := time.Now()
	first(began)
	if app.Holding(began) {
		l.pw = &picWait{desk: app.DesktopName(), at: l.okPic.n, since: began}
		app.WaitPicture(true)
	}
}

// add: this person's half of the loop. The loop itself never waits for the network: out's goroutine is the
// one that writes.
func (l *inLoop) add(one *seat, app *input.Applier) *inSeat {
	s := &inSeat{seat: one, app: app, speaks: one.inputRights(), ops: make(chan op, 4), results: make(chan opDone, 2)}
	send := func(typ byte, p []byte) error {
		if !s.says(typ) {
			return errViewOnly
		}
		return one.write(typ, p)
	}
	s.out = newSeatOutbox(l.x, one.ctx, func(err error) { l.x.endSeat(one, err) }, send)
	if one.sasWord == "" {
		one.sasWord = "unknown"
		if one.svc != nil {
			one.sasWord = one.svc.SASPolicy()
		}
	}
	// The key log's field (package keyfield): asked BEFORE a key or text is applied, on the
	// session's ack; a key's up and the PC's held_30s release say at least what its down said.
	rights := one.gs.rightsNow()
	if l.inj != nil && l.cfg.KeyField != nil && rights&grant.Input != 0 {
		s.probe = l.cfg.KeyField
	}
	if l.inj != nil && rights&grant.ClipFromPC != 0 {
		s.clipSeq = l.cfg.ClipSeq
	}
	l.seats = append(l.seats, s)
	go s.work(l.x.poke)
	return s
}

func (l *inLoop) has(s *inSeat) bool {
	for _, o := range l.seats {
		if o == s {
			return true
		}
	}
	return false
}

// desk: the Applier that is asked about the PC itself: of somebody whose input still runs, when there is one.
func (l *inLoop) desk() *input.Applier {
	for _, s := range l.seats {
		if !s.app.Stopped() {
			return s.app
		}
	}
	return l.seats[0].app
}

func (l *inLoop) held() (n int) {
	for _, s := range l.seats {
		n += s.app.Held()
	}
	return n
}

func (l *inLoop) lang() uint16 {
	if l.inj == nil {
		return 0
	}
	return l.inj.Layout()
}

// ---- who comes and goes ----

// join: somebody more on the picture. They hear the hello of the picture as it is now, then the input state.
func (l *inLoop) join(o *opening) bool {
	if !l.x.admit(o) {
		return false
	}
	one := o.seat
	desk := l.desk()
	if l.inj == nil && l.cfg.NewInjector != nil {
		// Whoever was here only watched, and was told nothing.
		if l.inject(); l.inj != nil {
			l.begin(desk, func(now time.Time) { desk.Arm(l.inj, now) })
		}
	}
	now := time.Now()
	var app *input.Applier
	l.look(now, func() { app = desk.Join(one.session, one.key, byte(one.gs.rightsNow()), one.gs.deadline, now) })
	s := l.add(one, app)
	h := l.x.hello
	h.W, h.H, h.Gen, h.Notice, h.Outputs = l.picW, l.picH, app.Gen(), one.notice, 0
	if l.cfg.NewInjector != nil && listed(l.scrV) {
		h.Outputs = 1
	}
	s.out.putHello(h.Marshal())
	l.state(s, true)
	l.watchSettle()
	l.others(s)
	return true
}

// stopAll: the service of a support session ends this worker: nobody's input goes on.
func (l *inLoop) stopAll() {
	l.service = nil
	for _, s := range l.seats {
		s.app.Stop()
	}
	if l.mayHold {
		l.mayHold = false
		l.x.a.holds.leave()
	}
	for _, s := range l.seats {
		l.stopped(s)
	}
}

// stopped: this person's input is over (their Applier was stopped); what waits is refused.
func (l *inLoop) stopped(s *inSeat) {
	s.notes()
	l.waitingOf(s, time.Now())
	s.drain()
	s.answerBehind()
	s.flush()
}

// release: ingest's release comes only as the session ends (its closeInput,
// or the page's heartbeat lapsed): let go, refuse what is still
// queued, and accept nothing more. Stop follows on the wire.
func (l *inLoop) release(s *inSeat) {
	s.app.ReleaseFor(input.ReasonServerRelease)
	s.notes()
	s.drain()
	s.app.Stop()
	l.stopped(s)
}

// letGo: the server's 'L': what they hold comes up and what they sent before it is refused. They go on.
func (l *inLoop) letGo(s *inSeat) {
	s.app.LetGo(input.ReasonServerRelease)
	l.stopped(s)
}

// leave: one person's part is over and the picture goes on.
func (l *inLoop) leave(s *inSeat) {
	s.app.Stop()
	l.stopped(s)
	for i, o := range l.seats {
		if o == s {
			l.seats = append(append([]*inSeat{}, l.seats[:i]...), l.seats[i+1:]...)
			break
		}
	}
	s.app.Leave()
	for r, n := range s.app.Counts {
		l.left.counts[r] += n
	}
	l.left.moves += s.app.Moves
	l.left.secure += s.app.SecureApplied
	close(s.ops)
	go func() { s.out.close(); close(s.over) }() // its last answers may take as long as a dead line does
	l.x.a.logf("input: seat %d let go", s.n)
}

// end: the picture's end. First every key comes up, whosever it is.
func (l *inLoop) end() {
	for _, s := range l.seats {
		s.app.Stop() // releases everything held, then nothing more
	}
	var out sync.WaitGroup
	for _, s := range l.seats {
		l.stopped(s)
		close(s.ops)
		out.Add(1)
		go func(s *inSeat) { defer out.Done(); s.out.close(); close(s.over) }(s)
	}
	out.Wait()
	l.stats(l.seats[0].last)
}

// ---- messages ----

// tend: what goes before this person's next message: their end, a release, a request that is done.
func (l *inLoop) tend(s *inSeat) (here bool) {
	for {
		if s.ctx.Err() != nil {
			if l.x.ctx.Err() == nil { // at the picture's end everybody goes together (end)
				l.leave(s)
			}
			return false
		}
		if s.n > 0 { // the first person's has its own place in the loop
			select {
			case <-s.releaseCh:
				l.release(s)
				continue
			default:
			}
		}
		select {
		case <-s.letGoCh:
			l.letGo(s)
		case d := <-s.results:
			if l.cfg.Support != nil && d.res == input.Applied && d.units != nil {
				// The request may have waited, and the helper may have been slow: a prompt or the sign-in
				// screen that came meanwhile, also one that is gone again, keeps the text here.
				now := time.Now()
				l.look(now, func() { l.tick(now) })
				s.app.TakeHoldChange()
				s.notes()
				l.checkPic(now)
				l.state(s, false)
				l.watchSettle()
				if s.app.DesktopName() != "Default" || s.app.Holding(now) {
					d.res, d.units, d.n = input.SecureDesktop, nil, 0
				}
			}
			if d.kind == input.KindClipFiles && d.res == input.Applied && (s.app.Holding(time.Now()) || l.inj != nil && l.inj.Desktop() != "Default") {
				d.res = input.SecureDesktop // the screen changed while it was put there (up to 20 s): no Ctrl+V is to follow
			}
			s.done(d)
		default:
			return true
		}
	}
}

// round: one message from each person in turn (rule 1). served has just had theirs.
func (l *inLoop) round(served *inSeat) {
	if served != nil && len(l.seats) == 1 {
		return
	}
	more := false
	n := len(l.seats)
	l.turn++
	for i, all := 0, append([]*inSeat(nil), l.seats...); i < n; i++ {
		s := all[(l.turn+i)%n]
		if l.x.ctx.Err() != nil {
			return
		}
		if !l.tend(s) || s == served {
			continue
		}
		if s.n == 0 && n == 1 {
			continue // alone: the loop takes theirs from the channel itself
		}
		select {
		case q := <-s.lateCh:
			l.silence(time.Now())
			s.late(q.m)
		default:
			select {
			case q := <-s.inputCh:
				l.message(s, q)
			default:
			}
		}
		more = more || len(s.inputCh)+len(s.lateCh) > 0
	}
	if more {
		l.x.poke()
	}
}

// message: one input message of this person.
func (l *inLoop) message(s *inSeat, q queued) {
	x, m := l.x, q.m
	x.mayHold.Store(true) // before the look at the context (sayMoved)
	if s.ctx.Err() != nil {
		s.app.Stop() // the stop came first: nothing queued is applied after it
	}
	// So with whatever else lets go: select picks any of what is ready.
	if isClosed(l.service) {
		s.refuse(m)
		l.stopAll()
		return
	}
	select {
	case <-s.releaseCh:
		s.refuse(m)
		l.release(s)
		return
	case <-s.letGoCh:
		s.refuse(m)
		l.letGo(s)
		return
	default:
	}
	silences := x.line.silences(time.Now()) // before the look at the line: a silence that begins after it counts
	if l.silence(time.Now()) {
		s.late(m)
		return
	}
	// The console is gone: watchConsole ends the session in a moment, and until then nothing is sent. A
	// wait may have ended for this just now, and the rest of its shortcut is a letter.
	_, sent := input.Header(m)
	if l.cfg.HasConsole != nil && !l.cfg.HasConsole() || sent < s.cutTo && ofShortcut(m) {
		s.refuse(m)
		return
	}
	l.waitingOf(s, time.Now()) // whoever they waited for may just have left: first what they sent before this
	pre := keyfield.NotKnown
	// The focused element is asked only on the user's desktop: on the secure desktop every
	// field is a password field (below), and what has the focus there is not ours to read.
	// A key that has to wait is asked for now and once more when it goes in (waitingOf).
	asks := s.probe != nil && s.ctx.Err() == nil && typesInto(s.key, s.session, m) && !s.app.Holding(time.Now()) && l.inj.Desktop() == "Default"
	if asks {
		pre = s.probe.Field() // before the key goes in: a Tab moves the focus
	}
	var before uint32
	// A copy key typed on the secure desktop copies nothing of the user's: it is never a mark. Nor is the click that ends
	// a hold: it is an answer to the picture.
	isCopy := s.clipSeq != nil && s.ctx.Err() == nil && !s.app.OnSecureDesktop() && !s.app.Holding(time.Now()) && mayCopyDown(s.key, s.session, m)
	if isCopy {
		before = s.clipSeq() // before the key goes in: the application copies after it
	}
	now := time.Now()
	var ch byte
	var seq uint64
	var res input.Result
	var ev input.Event
	l.into(s, sent, func() { l.look(now, func() { ch, seq, res, ev = s.app.ApplyCame(m, now, q.came) }) })
	if res != input.Waits {
		if asks {
			pre = l.after(s, ev, pre)
		}
		l.applied(s, ch, seq, res, ev, now, silences, pre, isCopy, before)
	} else {
		if s.asked == nil {
			s.asked = map[uint64]keyfield.Field{}
		}
		s.asked[seq] = pre
	}
	l.waiting(now)
	l.others(s)
	l.checkPic(now)
}

// stoodStill: the loop looks at what waits every 20 ms. When it did not for this long, the PC (or a question
// to Windows) held it up, and a key-up could not come in either.
const stoodStill = 100 * time.Millisecond

// waiting: what waited for somebody else's key or button and can be answered now.
func (l *inLoop) waiting(now time.Time) {
	still := now.Sub(l.awake)
	if still > 0 { // now may be from before a wait inside the injector (into)
		l.awake = now
	}
	if len(l.seats) == 1 && l.seats[0].app.OldestWaiting() == 0 {
		return
	}
	if still >= stoodStill { // the ticker comes every 20 ms
		waits := false
		for _, s := range l.seats {
			waits = s.app.StoodStill(still, now) || waits
		}
		if waits {
			l.still.n++
			l.still.max = max(l.still.max, still)
		}
	}
	for _, s := range l.seats {
		l.waitingOf(s, now)
	}
}

func (l *inLoop) waitingOf(s *inSeat, now time.Time) {
	for {
		// Nothing that waited goes in after their end, their release or the server's 'L', nor once the
		// console is gone: as in message.
		if s.app.OldestWaiting() != 0 && !s.app.Stopped() {
			if s.ends() {
				s.app.LetGo(input.ReasonServerRelease)
			} else if l.cfg.HasConsole != nil && !l.cfg.HasConsole() {
				s.app.DropWaiting()
			}
		}
		ev, ready := s.app.Waiting(now)
		if !ready {
			return
		}
		pre, asks := keyfield.NotKnown, false
		var before uint32
		isCopy := false
		if !s.app.Stopped() && !l.silent {
			types := ev.Kind == input.KindKey || ev.Kind == input.KindText
			if asks = s.probe != nil && types && !s.app.Holding(now) && l.inj.Desktop() == "Default"; asks {
				pre = s.probe.Field()
			}
			if isCopy = s.clipSeq != nil && !s.app.OnSecureDesktop() && !s.app.Holding(now) && mayCopyPress(ev); isCopy {
				before = s.clipSeq()
			}
		}
		silences := l.x.line.silences(now)
		var seq uint64
		var res input.Result
		l.into(s, s.app.OldestWaiting(), func() { l.look(now, func() { seq, res, ev = s.app.TakeWaiting(now) }) })
		if asks {
			pre = l.after(s, ev, pre)
		}
		pre = keyfield.Stricter(s.asked[seq], pre)
		delete(s.asked, seq)
		l.applied(s, input.ChanIn, seq, res, ev, now, silences, pre, isCopy, before)
		s.answerBehind()
	}
}

// after: a text may have waited in the injector (input.Late), and a click before it moved the keyboard meanwhile,
// perhaps into a password box: the stricter of the field before (pre) and the field now.
func (l *inLoop) after(s *inSeat, ev input.Event, pre keyfield.Field) keyfield.Field {
	if ev.Kind != input.KindText {
		return pre
	}
	post := keyfield.NotKnown
	if l.inj.Desktop() == "Default" {
		post = s.probe.Field()
	}
	return keyfield.Stricter(pre, post)
}

// applied: the applier has judged this message; what follows from that.
func (l *inLoop) applied(s *inSeat, ch byte, seq uint64, res input.Result, ev input.Event, now time.Time, silences uint64, pre keyfield.Field, isCopy bool, before uint32) {
	if isCopy && res == input.Applied && ch == input.ChanIn {
		s.remember(ev, copyMark{seq: seq, clip: before, at: now, foreign: s.app.Foreign(), acts: s.actsNow()})
	}
	if res == input.Applied && (ev.Kind == input.KindMove || ev.Kind == input.KindButton || ev.Kind == input.KindWheel) {
		l.x.lookAt(int(ev.X), int(ev.Y))
	}
	if res == input.Stopped && !s.app.Stopped() {
		if to := s.pageLetGo.Load(); to > seq {
			s.cutTo = to
			s.app.Cut(to)
		}
	}
	s.notes() // a release this message caused (a desktop change) comes before its answer
	f := ackField(&s.fields, ev, res, fieldOn(s.app.OnSecureDesktop(), pre))
	if res == input.Pending && ev.Kind == input.KindOutput {
		// another screen: looked up in the PC's own list, then asked of the capture
		res = l.x.askScreen(s.app, l.scrV, ev.Output, now)
		s.app.Counts[res]++
		if s.app.TakeHoldChange() {
			l.state(s, false)
			l.watchSettle()
		}
	}
	if res == input.Pending {
		o := op{seq: seq, ev: ev, silences: silences}
		if ev.Kind == input.KindClipGet && ev.CopyKey != 0 {
			// read now: the helper reads after this
			m, at := s.markOf(ev.CopyKey), time.Now()
			o.changed, o.seen = copyChanged(s.clipSeq, *m, ev.CopyKey, at)
			o.changed = o.changed && m.foreign == s.app.Foreign() && (m != &s.press || s.pressIsTheirs(at))
		}
		if ev.Kind == input.KindClipGet && s.app.Guest() {
			o.changed, o.acts = s.guestGet(ev.CopyKey, o.changed), s.actsNow()
		}
		select {
		case s.ops <- o:
			return
		default:
			s.unasked(ev.Kind)
			res = input.Busy
			s.app.Counts[res]++
		}
	}
	if ch == input.ChanIn && seq != 0 {
		a := input.Ack{Ch: ch, Seq: seq, Result: keyfield.Mark(res, f), Lang: l.lang()}
		if n, m := s.app.Partial(); res == input.InjectFailed && m > 0 {
			a.N, a.Of = uint16(n), uint16(m)
		}
		s.answer(a)
		if len(s.acks) >= 64*input.AckLen {
			s.flush()
		}
	}
	if s.app.TakeHoldChange() || res == input.SecureDesktop || res == input.StaleGen || s.app.OnSecureDesktop() {
		l.state(s, false)
		l.watchSettle()
	}
}

// others: what one person's message or coming changed for everybody else is said to them too: the desktop, the
// generation, their own hold, and what the PC let go of.
func (l *inLoop) others(than *inSeat) {
	for _, s := range l.seats {
		if s == than {
			continue
		}
		s.notes()
		if s.app.TakeHoldChange() || s.last.Gen != s.app.Gen() || s.last.Desktop != s.app.DesktopName() {
			l.state(s, false)
			l.watchSettle()
		}
	}
}

// silence (silence.go): the server has said nothing for InputQuiet. Everything held is let
// go, once, and nothing is applied until what arrives is known to be fresh. The session goes on.
func (l *inLoop) silence(now time.Time) bool {
	is := l.x.line.silent(now)
	switch {
	case is && !l.silent:
		l.x.ic.Silences.Add(1)
		l.silent = true
		for _, s := range l.seats {
			s.app.LetGo(input.ReasonServerRelease) // the nearest word there is (silence.go)
			s.notes()
			l.waitingOf(s, now)
		}
		l.x.a.logf("input: the server has said nothing for %s: every key let go, input is off until the line is fresh again", InputQuiet)
	case !is && l.silent:
		l.x.a.logf("input: the line is fresh again: input is on (%d messages from the silence refused so far)", l.x.ic.Late.Load())
	}
	l.silent = is
	return is
}

func (l *inLoop) tick(now time.Time) {
	for _, s := range l.seats {
		s.app.Tick(now)
	}
}

// ---- what is said ----

func (l *inLoop) state(s *inSeat, force bool) { l.say(s, force, force) }

// say: the input state of this person, when it changed or force. held: also look whether somebody else holds
// something down. That comes and goes with every letter, so it is looked at once a second and with the
// states that are said anyway.
func (l *inLoop) say(s *inSeat, force, held bool) {
	x, app := l.x, s.app
	now := time.Now()
	st := pcctl.InputState{Desktop: app.DesktopName(), Gen: app.Gen(), Layout: input.LayoutWord(l.lang()), SAS: s.sasWord, W: l.picW, H: l.picH, Out: l.outText}
	st.Secure = inputDropped(l.inj != nil, app, st.Desktop, now)
	if l.inj != nil {
		st.Hold = app.HoldWord(now)
	}
	if st.Held = s.last.Held; held || st != s.last {
		st.Held = app.OthersHold()
	}
	s.inputHeld.Store(st.Hold != "")
	if st.Hold != "" || st.Desktop != "Default" {
		s.forgetCopy()
	}
	if force || st != s.last {
		if s == l.seats[0] && (st.Desktop != s.last.Desktop || st.Hold != s.last.Hold) {
			// The worker's log says which desktop Windows shows (its fixed names: Default, Winlogon,
			// ...) and the hold, so a test run can tell where the lock screen and each prompt are.
			x.a.logf("input: input desktop %q, hold %q, generation %d", st.Desktop, st.Hold, st.Gen)
		}
		from := s.last.Hold
		s.last = st
		if s.says(pcctl.TypeInputState) {
			// from wait to click: a key frame is asked for once this note is written (outbox.go)
			s.out.putState(st.Marshal(), st.Desktop, from == input.HoldWait && st.Hold == input.HoldClick)
		}
	}
	if s == l.seats[0] {
		l.stats(st)
	}
}

// everyState: the picture is another one: everybody hears it at once, after what the PC let go of for it.
func (l *inLoop) everyState() {
	for _, s := range l.seats {
		s.notes()
		s.flush()
		l.state(s, true)
	}
}

func (l *inLoop) tickState(now time.Time) {
	for _, s := range l.seats {
		s.notes()
	}
	l.checkPic(now)
	for _, s := range l.seats {
		l.say(s, false, true)
	}
}

// look: f may look at the input desktop (Apply, Tick); a change of it starts the wait for its
// picture, with the capture's counts taken before this look and before the last one that saw
// the old desktop.
func (l *inLoop) look(now time.Time, f func()) {
	p := l.x.pictureNow()
	app := l.desk()
	d := app.DesktopName()
	f()
	switch nd := app.DesktopName(); {
	case nd == d:
		l.okPic = p
	case app.Holding(now):
		l.pw = &picWait{desk: nd, prev: l.okPic.n, at: p.n, since: now}
		app.WaitPicture(true)
	default:
		l.pw = nil
		app.WaitPicture(false)
	}
}

// checkPic: the picture of the new desktop came (the hold may go on to "click", and the key
// frame is asked then, in state), or the wait is logged on the PC once when the settle second
// ends first and once more after picLateLog. Never a timer of its own: a desktop the capture
// never reaches stays "wait" (nothing is applied; the page says so and offers the Classic
// picture), until the input desktop changes again or the session ends.
func (l *inLoop) checkPic(now time.Time) {
	pw, x := l.pw, l.x
	if pw == nil {
		return
	}
	p := x.pictureNow()
	if pictureOf(p, *pw) {
		x.a.logf("input: the capture's first picture of %q came %d ms after the change", pw.desk, now.Sub(pw.since).Milliseconds())
		l.pw = nil
		if l.desk().WaitPicture(false) {
			for _, s := range l.seats {
				l.state(s, false)
			}
		}
		return
	}
	if pw.said == 0 && !l.desk().SettleEnds().After(now) {
		pw.said = 1
		x.ic.PictureLate.Add(1)
		x.a.logf("input: the settle second is over but the capture has not handed out a picture of %q yet (capture on %q, %d pictures): the hold stays wait", pw.desk, p.desk, p.n)
	}
	if pw.said == 1 && now.Sub(pw.since) >= picLateLog {
		pw.said = 2
		x.a.logf("input: still no picture of %q from the capture %v after the change (capture on %q, %d pictures): input stays held; the Classic picture works there", pw.desk, picLateLog, p.desk, p.n)
	}
}

func (l *inLoop) watchSettle() {
	e := l.desk().SettleEnds()
	if e.IsZero() || e.Equal(l.settleAt) || !e.After(time.Now()) {
		return
	}
	l.settleAt = e
	if l.settleT != nil {
		l.settleT.Stop()
	}
	l.settleT = time.NewTimer(time.Until(e) + 5*time.Millisecond)
	l.settleC = l.settleT.C
}

// errViewOnly: the input loop of a session with no input right writes nothing to ingest.
var errViewOnly = errors.New("input: this session has no input right; nothing is said about input")

// write: the control connection (wr replaces it in the input loop's tests).
func (x *sess) write(typ byte, p []byte) error {
	if x.wr != nil {
		return x.wr(typ, p)
	}
	return x.cc.Write(typ, p)
}

// stats: the picture's, so everybody's counts together, also of those who have left.
func (l *inLoop) stats(st pcctl.InputState) {
	x := l.x
	res := map[string]uint64{}
	add := func(m map[input.Result]uint64) {
		for k, v := range m {
			res[k.String()] += v
		}
	}
	add(l.left.counts)
	moves, secure := l.left.moves, l.left.secure
	for _, s := range l.seats {
		add(s.app.Counts)
		moves += s.app.Moves
		secure += s.app.SecureApplied
	}
	if n := x.ic.TextsSent.Load(); n > 0 {
		res[input.Applied.String()] += n
	}
	if n := x.ic.TextsStopped.Load(); n > 0 {
		res[input.Stopped.String()] += n
	}
	is := InputStats{Build: l.build, Rights: l.seats[0].gs.rightsNow().String(), Received: x.ic.Received.Load(), Overflow: x.ic.Overflow.Load(),
		Releases: x.ic.Releases.Load(), Silences: x.ic.Silences.Load(), Late: x.ic.Late.Load(), AcksLost: x.ic.AcksLost.Load(), Moves: moves, Results: res, Held: l.held(), Desktop: st.Desktop, Gen: st.Gen,
		SecureApplied: secure, HoldKeyFrames: x.ic.HoldKeys.Load(), HoldPictureLate: x.ic.PictureLate.Load(), Notice: x.notice, SAS: st.SAS}
	if len(l.seats) > 1 {
		is.Seats = len(l.seats)
	}
	is.StoodStill, is.StoodStillMs = l.still.n, l.still.max.Milliseconds()
	x.count(func(s *Stats) { s.Input = &is })
}

func (g *grantState) rightsNow() grant.Rights { g.mu.Lock(); defer g.mu.Unlock(); return g.rights }

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c: // a nil one is never ready
		return true
	default:
		return false
	}
}

// ofShortcut: m presses a key or a button or turns the wheel, which means something else without the Ctrl,
// Shift, Alt or Windows key before it. Text does not, and what lets a key go is never refused for this.
func ofShortcut(m []byte) bool {
	c, err := input.Split(m)
	if err != nil || c.Ch != input.ChanIn || len(c.Body) == 0 || letsGo(m) {
		return false
	}
	switch c.Body[0] {
	case input.KindKey, input.KindButton, input.KindWheel:
		return true
	}
	return false
}

// typesInto: m is a key or text message this session's key authenticates (a peek: nothing is
// applied or counted; Apply checks it again). Only those ask the focused element.
func typesInto(key []byte, session [16]byte, m []byte) bool {
	if ch, _ := input.Header(m); ch != input.ChanIn {
		return false
	}
	c, err := input.CheckPC(key, session, m)
	if err != nil {
		return false
	}
	ev, err := input.Decode(c.Body)
	return err == nil && (ev.Kind == input.KindKey || ev.Kind == input.KindText)
}

// fieldOn (the key log's rule for the secure screen): a key or typed text handled while the input desktop was
// not the user's (sign-in, the lock screen's password box, the Ctrl+Alt+Del menu, a UAC prompt), or
// inside the hold after a change of the input desktop (the rest of what was typed into the secure
// screen, arriving after it closed), is a PASSWORD field, always, whatever the probe said and
// whether it was applied or refused: ingest then keeps a dot and never the key.
func fieldOn(secure bool, pre keyfield.Field) keyfield.Field {
	if secure {
		return keyfield.Secret
	}
	return pre
}

// inputDropped: InputState.Secure, "input is dropped now": on a desktop input may not reach, or in
// the settle time after a change of the input desktop (either way). While keys wait for a click
// it is false: clicks go through, and an older page must not tell the person to use Classic then.
// false without an injector.
func inputDropped(hasInj bool, app *input.Applier, desk string, now time.Time) bool {
	return hasInj && (!app.InputAllowedOn(desk) || app.Settling(now) || app.HiddenSecure(desk))
}

// ackField: the field a message's ack names. Only keys and text carry one; on the secure desktop
// the caller passes keyfield.Secret (fieldOn); a key's up or repeat takes the stricter of its own
// look and its down's (keyprobe.Tracker); the page's release lets go of everything.
func ackField(t *keyprobe.Tracker, ev input.Event, res input.Result, pre keyfield.Field) keyfield.Field {
	switch ev.Kind {
	case input.KindKey:
		return t.Key(input.Key{Scan: ev.Scan, Ext: ev.Extended()}, ev.Down, pre)
	case input.KindText:
		return pre
	case input.KindRelease:
		if res == input.Applied {
			t.ReleasedAll()
		}
	}
	return keyfield.NotKnown
}

// noteField: a release the PC made by itself. held_30s names one key: it carries the field of that
// key's down (nothing when no down was seen). A release of everything carries no field and forgets
// every key.
func noteField(t *keyprobe.Tracker, n input.Ack) input.Ack {
	if n.Ch != input.AckPCRelease {
		return n
	}
	if byte(n.Result) == input.ReasonHeld30s {
		n.Result = keyfield.Mark(n.Result, t.Released(input.Key{Scan: n.N, Ext: n.Lang == 1}))
	} else {
		t.ReleasedAll()
	}
	return n
}

// picSeen: what the capture loop last handed to the encoder as a NEW picture (a picture the
// capture returned, never the last one sent again while nothing changed): how many such pictures
// in all (n), the desktop the capture was attached to for the last one (desk; "" = the source
// cannot say, named false), and n at the first picture on that desktop (from).
type picSeen struct {
	n, from uint64
	desk    string
	named   bool
}

// desktopNamer: a source that can say which desktop its capture is attached to (screen.Source).
type desktopNamer interface{ CaptureDesktop() string }

// notePicture: the capture loop handed out a new picture (captureLoop, on its own thread).
func (x *sess) notePicture(src FrameSource) {
	desk, named := "", false
	if d, ok := src.(desktopNamer); ok {
		desk, named = d.CaptureDesktop(), true
	}
	x.picMu.Lock()
	x.pic.n++
	if named != x.pic.named || desk != x.pic.desk || x.pic.n == 1 {
		x.pic.from = x.pic.n
	}
	x.pic.desk, x.pic.named = desk, named
	x.picMu.Unlock()
}

func (x *sess) pictureNow() picSeen {
	x.picMu.Lock()
	defer x.picMu.Unlock()
	return x.pic
}

// picWait: the hold after a change of the input desktop waits for a picture of the new desktop.
// prev: the capture's count taken before the last look that still saw the OLD desktop; at: the
// count taken before the look that saw the change.
type picWait struct {
	desk     string
	prev, at uint64
	since    time.Time
	said     int // what the log has said: 1 the settle ended first, 2 still waiting after picLateLog
}

// pictureOf: the capture has handed out a picture of desktop w.desk since the change: its desktop
// is w.desk AND either its run of pictures on that desktop began after the last look that saw the
// old desktop (the capture followed the change, even if the input loop noticed it later and the
// screen has been still since), or it handed out a picture after the change was noticed. The last
// picture sent again does not count (notePicture never sees it). A source that cannot name its
// desktop (a test generator) is taken on the second rule alone.
func pictureOf(p picSeen, w picWait) bool {
	if !p.named {
		return p.n > w.at
	}
	return p.desk == w.desk && (p.from > w.prev || p.n > w.at)
}

// picLateLog: a hold still waiting for its picture this long after the change is logged once more.
const picLateLog = 10 * time.Second
