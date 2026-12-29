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
	ClipPut(units []uint16) input.Result
	ClipGet() ([]uint16, input.Result)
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
}

type op struct {
	seq uint64
	ev  input.Event
	// A get with a copy key: changed = the clipboard changed after the PC
	// applied that key-down. A get with a copy key that did not change never
	// reaches the helper: nothing of the PC's clipboard is read or sent.
	changed bool
	// line.silences when the request was taken: another number when its turn comes = not run.
	silences uint64
}

type opDone struct {
	seq     uint64
	res     input.Result
	n       int
	units   []uint16
	copyKey uint64
	flags   byte
}

// copyMark: the technician's last C or X key-down this session applied, the
// clipboard's sequence number just before it went in, and when it went in by
// this PC's own clock.
type copyMark struct {
	seq  uint64
	clip uint32
	at   time.Time
}

// copyProofAge: a get naming a copy key proves a copy only this long after that
// key went in, by this PC's clock (the page asks for about 2 s). A get that
// arrives later, however it was held on the way, answers "not changed": a copy
// the PC user makes later is never handed over as the technician's.
var copyProofAge = 3 * time.Second

// Scan codes of C and X (package input's table): the copy and cut keys.
const scanC, scanX = 0x2E, 0x2D

// copyKeyDown: m is a first key-down (not a repeat) of C or X that this
// session's key authenticates (a peek: nothing applied or counted). Only those
// are remembered; whether Ctrl was held is the page's to say, by naming the
// key's sequence number in its get.
func copyKeyDown(key []byte, session [16]byte, m []byte) bool {
	if ch, _ := input.Header(m); ch != input.ChanIn {
		return false
	}
	c, err := input.CheckPC(key, session, m)
	if err != nil {
		return false
	}
	ev, err := input.Decode(c.Body)
	return err == nil && ev.Kind == input.KindKey && ev.KeyDown() && ev.Flags&input.FlagRepeat == 0 &&
		!ev.Extended() && (ev.Scan == scanC || ev.Scan == scanX)
}

// copyChanged: did the clipboard change after the remembered copy key went
// down, for a get naming that key that arrives within copyProofAge of it.
// Unknown (no reader, a zero, no time) is "no".
func copyChanged(clipSeq func() uint32, mark copyMark, copyKey uint64, now time.Time) bool {
	if clipSeq == nil || copyKey == 0 || mark.seq != copyKey || mark.clip == 0 || mark.at.IsZero() {
		return false
	}
	if age := now.Sub(mark.at); age < 0 || age > copyProofAge {
		return false
	}
	cur := clipSeq()
	return cur != 0 && cur != mark.clip
}

// The input queue's places. The loop can stand still for some seconds (input.Waiter, a slow program at the
// other end), and a queue that is full then must not lose what lets a key go. Moves are dropped first: there
// are many, and each click says its own place. The last places are for key-ups, button-ups and releases.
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

// takeInput: the control reader hands a message to the input loop, and never waits for it. fresh false: it
// was typed blind during a silence, perhaps: answered, never applied.
func (x *sess) takeInput(m []byte, fresh bool) {
	x.ic.Received.Add(1)
	ch := x.inputCh
	if !fresh {
		ch = x.lateCh
	}
	most := cap(ch) - queueUps
	switch c, _ := input.Header(m); {
	case c == input.ChanMove:
		most = queueMoves
	case letsGo(m):
		most = cap(ch)
	}
	if len(ch) >= most { // only this goroutine puts anything in
		x.ic.Overflow.Add(1)
		return
	}
	if fresh && isRelease(x.key, x.start.Session, m) {
		_, seq := input.Header(m)
		x.pageLetGo.Store(seq) // before it is queued: a wait in the loop ends for it (input.Waiter)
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

// isRelease: m is the page's release, and this session's key authenticates it.
func isRelease(key []byte, session [16]byte, m []byte) bool {
	if !letsGo(m) {
		return false
	}
	c, err := input.CheckPC(key, session, m)
	return err == nil && len(c.Body) > 0 && c.Body[0] == input.KindRelease
}

// inputLoop owns the Applier: every input message of the session goes
// through it, on this ONE goroutine. SAS and clipboard requests run on a
// second goroutine, one at a time, so a slow helper never holds a key.
// w, h: the first picture's size.
func (x *sess) inputLoop(w, h int, done chan<- struct{}) {
	defer close(done)
	cfg := x.a.cfg
	var inj input.Injector
	build := "none"
	if cfg.NewInjector != nil {
		build = "scancode"
		if x.gs.rights&(grant.Input|grant.ClipToPC|grant.ClipFromPC) != 0 {
			var err error
			if inj, err = cfg.NewInjector(); err != nil {
				x.a.logf("input: no injector: %v", err)
				inj = nil
			}
		}
	}
	app := input.NewApplier(x.start.Session, x.key, byte(x.gs.rights), w, h, inj, x.gs.deadline)
	app.Full(x.full[0], x.full[1])
	app.AllowSecureDesktops(cfg.SecureDesktops...)
	// The hold after a change of the input desktop leaves "wait" only once the capture has handed
	// out a picture OF THE NEW DESKTOP (pictureOf): until then the encoder may still be sending the
	// old desktop's picture (Desktop Duplication not rebuilt yet on the new desktop: the capture
	// returns nothing and the last picture is sent again), and the page must not be asked for a
	// click on it.
	var pw *picWait
	okPic := x.pictureNow() // taken before the last look that saw the input desktop unchanged
	began := time.Now()
	app.Begin(began) // a session that starts on the secure screen starts in the hold
	if app.Holding(began) {
		pw = &picWait{desk: app.DesktopName(), at: okPic.n, since: began}
		app.WaitPicture(true)
	}
	if c, ok := inj.(interface{ Close() }); ok {
		// The injector's thread and its desktop handle (possibly the secure desktop's) end with
		// the session; Stop's key-ups go out first (the deferred close runs after the loop).
		defer c.Close()
	}
	// A session whose grant names no input right (a PLSG1 grant: view only) says NOTHING about input
	// to ingest: no input state, no acks, no clipboard text. Ingest asked for none and counts each
	// as input_unexpected; a view-only test
	// session logged exactly one, this loop's first state(true). The loop still runs
	// (nothing reaches it: ingest forwards no input for such a session, and what did would be
	// refused by the applier, whose rights byte has no input bit). Rights never change in a live
	// session (a renew with other rights ends it), so this is decided once.
	speaks := x.gs.rights&(grant.Input|grant.ClipToPC|grant.ClipFromPC) != 0
	send := func(typ byte, p []byte) error {
		if !speaks {
			return errViewOnly
		}
		return x.write(typ, p)
	}
	// The loop itself never waits for the network: out's goroutine is the one that calls send.
	out := newOutbox(x, send)
	svc := cfg.Service
	sasWord := "unknown"
	if svc != nil {
		sasWord = svc.SASPolicy()
	}
	ops := make(chan op, 4) // bounded: a fifth waiting request is "busy"
	results := make(chan opDone, 2)
	go func() {
		for o := range ops {
			d := opDone{seq: o.seq, res: input.NotInThisBuild}
			if x.ctx.Err() != nil || x.line.silences(time.Now()) != o.silences {
				// It waited behind a slow one, and meanwhile the session ended (a revoke too) or the
				// server went silent, whether or not that silence is over by now: not run.
				d.res = input.Stopped
			} else if svc != nil {
				switch o.ev.Kind {
				case input.KindSAS:
					d.res = svc.SAS()
				case input.KindClipPut:
					d.res = svc.ClipPut(o.ev.Units)
				case input.KindClipGet:
					d.copyKey = o.ev.CopyKey
					if o.ev.CopyKey != 0 && !o.changed {
						// Nothing proves the technician's copy key copied: the old
						// clipboard is not read, and the answer carries no text.
						d.res, d.units = input.Applied, []uint16{}
						break
					}
					if o.ev.CopyKey != 0 {
						d.flags = input.ClipChanged
					}
					d.units, d.res = svc.ClipGet()
					d.n = len(d.units)
				}
			}
			select {
			case results <- d:
			case <-x.ctx.Done():
			}
		}
	}()
	defer close(ops)

	var acks []byte
	flush := func() {
		if len(acks) == 0 || !speaks {
			acks = acks[:0]
			return
		}
		out.putAcks(acks)
		acks = acks[:0]
	}
	lang := func() uint16 {
		if inj == nil {
			return 0
		}
		return inj.Layout()
	}
	var last pcctl.InputState
	picW, picH := w, h // the picture clicks are mapped to now (it changes when the screen does)
	// More than one screen (screens.go): the capture's newest view, the RTP timestamp from which
	// the picture is of the shown screen and why, and the list as the state carries it. A session
	// whose source lists no screens says none; and until the shown screen changes for the first
	// time (asked or not) the applier is told nothing: clicks are mapped as they always were.
	scrV, scrTS, scrWhy := x.view0, uint32(0), uint8(screens.WhyStart)
	outText, scrSaid := "", false
	state := func(force bool) {
		now := time.Now()
		st := pcctl.InputState{Desktop: app.DesktopName(), Gen: app.Gen(), Layout: input.LayoutWord(lang()), SAS: sasWord, W: picW, H: picH, Out: outText}
		st.Secure = inputDropped(inj != nil, app, st.Desktop, now)
		if inj != nil {
			st.Hold = app.HoldWord(now)
		}
		x.inputHeld.Store(st.Hold != "")
		if force || st != last {
			if st.Desktop != last.Desktop || st.Hold != last.Hold {
				// The worker's log says which desktop Windows shows (its fixed names: Default, Winlogon,
				// ...) and the hold, so a test run can tell where the lock screen and each prompt are.
				x.a.logf("input: input desktop %q, hold %q, generation %d", st.Desktop, st.Hold, st.Gen)
			}
			from := last.Hold
			last = st
			if speaks {
				// from wait to click: a key frame is asked for once this note is written (outbox.go)
				out.putState(st.Marshal(), st.Desktop, from == input.HoldWait && st.Hold == input.HoldClick)
			}
		}
		x.setInputStats(app, build, st)
	}
	// look: f may look at the input desktop (Apply, Tick); a change of it starts the wait for its
	// picture, with the capture's counts taken before this look and before the last one that saw
	// the old desktop.
	look := func(now time.Time, f func()) {
		p := x.pictureNow()
		d := app.DesktopName()
		f()
		switch nd := app.DesktopName(); {
		case nd == d:
			okPic = p
		case app.Holding(now):
			pw = &picWait{desk: nd, prev: okPic.n, at: p.n, since: now}
			app.WaitPicture(true)
		default:
			pw = nil
			app.WaitPicture(false)
		}
	}
	// checkPic: the picture of the new desktop came (the hold may go on to "click", and the key
	// frame is asked then, in state), or the wait is logged on the PC once when the settle second
	// ends first and once more after picLateLog. Never a timer of its own: a desktop the capture
	// never reaches stays "wait" (nothing is applied; the page says so and offers the Classic
	// picture), until the input desktop changes again or the session ends.
	checkPic := func(now time.Time) {
		if pw == nil {
			return
		}
		p := x.pictureNow()
		if pictureOf(p, *pw) {
			x.a.logf("input: the capture's first picture of %q came %d ms after the change", pw.desk, now.Sub(pw.since).Milliseconds())
			pw = nil
			if app.WaitPicture(false) {
				state(false)
			}
			return
		}
		if pw.said == 0 && !app.SettleEnds().After(now) {
			pw.said = 1
			x.ic.PictureLate.Add(1)
			x.a.logf("input: the settle second is over but the capture has not handed out a picture of %q yet (capture on %q, %d pictures): the hold stays wait", pw.desk, p.desk, p.n)
		}
		if pw.said == 1 && now.Sub(pw.since) >= picLateLog {
			pw.said = 2
			x.a.logf("input: still no picture of %q from the capture %v after the change (capture on %q, %d pictures): input stays held; the Classic picture works there", pw.desk, picLateLog, p.desk, p.n)
		}
	}
	// The end of the settle time is told to the page when it happens, not at the next tick (a page
	// waiting for "not dropped" must not show a false line in between).
	var settleAt time.Time
	var settleT *time.Timer
	var settleC <-chan time.Time
	watchSettle := func() {
		e := app.SettleEnds()
		if e.IsZero() || e.Equal(settleAt) || !e.After(time.Now()) {
			return
		}
		settleAt = e
		if settleT != nil {
			settleT.Stop()
		}
		settleT = time.NewTimer(time.Until(e) + 5*time.Millisecond)
		settleC = settleT.C
	}
	defer func() {
		if settleT != nil {
			settleT.Stop()
		}
	}()
	state(true)
	watchSettle()
	fl := time.NewTicker(20 * time.Millisecond)
	defer fl.Stop()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	var again <-chan time.Time // the state once more after a size change (nil: not armed)
	// The key log's field (package keyfield): asked BEFORE a key or text is applied, on the
	// session's ack; a key's up and the PC's held_30s release say at least what its down said.
	var probe FieldProbe
	if inj != nil && cfg.KeyField != nil && x.gs.rights&grant.Input != 0 {
		probe = cfg.KeyField
	}
	var fields keyprobe.Tracker
	var mark copyMark
	clipSeq := cfg.ClipSeq
	if x.gs.rights&grant.ClipFromPC == 0 || inj == nil {
		clipSeq = nil
	}
	notes := func() {
		for _, n := range app.TakeNotes() {
			acks = input.AppendAck(acks, noteField(&fields, n))
		}
	}
	// refuse: a forwarded message answered "stopped" without being applied.
	refuse := func(m []byte) {
		ch, seq := input.Header(m)
		app.Counts[input.Stopped]++
		if ch == input.ChanIn && seq != 0 {
			acks = input.AppendAck(acks, input.Ack{Ch: ch, Seq: seq, Result: input.Stopped})
		}
	}
	// silence (silence.go): the server has said nothing for InputQuiet. Everything held is let
	// go, once, and nothing is applied until what arrives is known to be fresh. The session goes on.
	silent := false
	silence := func(now time.Time) bool {
		s := x.line.silent(now)
		switch {
		case s && !silent:
			x.ic.Silences.Add(1)
			app.ReleaseFor(input.ReasonServerRelease) // the nearest word there is (silence.go)
			notes()
			x.a.logf("input: the server has said nothing for %s: every key let go, input is off until the line is fresh again", InputQuiet)
		case !s && silent:
			x.a.logf("input: the line is fresh again: input is on (%d messages from the silence refused so far)", x.ic.Late.Load())
		}
		silent = s
		return s
	}
	late := func(m []byte) { x.ic.Late.Add(1); refuse(m) }
	// A support session's service asks to let go before it ends this worker by force (Agent.LetGo).
	letGo, mayHold := x.a.holds.enter()
	if mayHold {
		defer func() {
			if mayHold {
				x.a.holds.leave() // the loop ends only after app.Stop
			}
		}()
	} else {
		app.Stop()
	}
	resized := func(sz [4]int) {
		// The screen changed size and the session goes on: clicks map to the new size under a
		// new generation, held buttons are let go (keys stay), and the page hears both at once.
		if app.ResizeOf(sz[0], sz[1], sz[2], sz[3]) {
			picW, picH = sz[0], sz[1]
			notes()
			flush()
			state(true)
			again = time.After(StateAgainAfterResize)
		}
	}
	shown := func(m screenMsg) {
		// The picture is of another screen from its next frame on (the capture loop waits
		// here before it encodes it): the rectangle, the size and a new generation are taken
		// as one step, and the page hears generation, size, list and the frame it starts at
		// in ONE message.
		// A list still waiting is of the screen before this one (the capture loop wrote it a
		// frame earlier): it is thrown away, never applied after this.
		select {
		case <-x.listCh:
		default:
		}
		scrV, scrTS, scrWhy, scrSaid = m.v, m.ts, m.why, true
		picW, picH = m.w, m.h
		app.SetScreenOf(screenOf(m.v), m.w, m.h, m.fw, m.fh, time.Now())
		// No list that can be said for this generation: none is said, never the old one.
		outText = screenText(scrV, scrTS, scrWhy, picW, picH)
		notes()
		flush()
		state(true)
		again = time.After(StateAgainAfterResize)
		close(m.done)
	}
	// What ends a wait inside the injector at once, so that nothing which lets go stands behind it.
	var waits uint64 // the sequence number of the message that is applied now
	if w, ok := inj.(input.Waiter); ok {
		w.WaitsUntil(func() bool {
			now := time.Now()
			if x.ctx.Err() != nil || isClosed(letGo) || len(x.releaseCh) > 0 || x.line.silent(now) ||
				now.After(x.gs.deadline()) || cfg.HasConsole != nil && !cfg.HasConsole() {
				return true
			}
			// Another screen, or another size of it, does not end the wait: it is taken in the middle of it (this
			// is the loop's own goroutine). The capture loop stands still until its screen is taken, and a wait
			// that ended here would cost the technician the shortcut. The key that waits has no place on a screen.
			select {
			case m := <-x.screenCh:
				shown(m)
			case sz := <-x.resizeCh:
				resized(sz)
			default:
			}
			return false
		}, func() bool { return x.pageLetGo.Load() > waits })
	}
	// cutTo: such a wait ended because of the page's release with this number. The rest of the shortcut that
	// stands before it is refused too: without its Ctrl the A of a Ctrl+A is a letter.
	var cutTo uint64
	// drain: everything still queued is refused (It arrived before
	// the release or the stop, and must not be applied after it), the requests that
	// wait behind a slow one included.
	drain := func() {
		for {
			select {
			case q := <-x.inputCh:
				refuse(q.m)
			case q := <-x.lateCh:
				late(q.m)
			case o := <-ops:
				app.Counts[input.Stopped]++
				acks = input.AppendAck(acks, input.Ack{Ch: input.ChanIn, Seq: o.seq, Result: input.Stopped})
			default:
				return
			}
		}
	}
	stopFor := func() {
		letGo = nil
		app.Stop()
		if mayHold {
			mayHold = false
			x.a.holds.leave()
		}
		notes()
		drain()
		flush()
	}
	// ingest's release comes only as the session ends (its closeInput, or the page's heartbeat lapsed): let
	// go, refuse what is still queued, and accept nothing more. Stop follows on the wire.
	released := func() {
		app.ReleaseFor(input.ReasonServerRelease)
		notes()
		drain()
		app.Stop()
		flush()
	}
	for {
		x.mayHold.Store(app.Held() > 0)
		select {
		case <-x.ctx.Done():
			app.Stop() // releases everything held, then nothing more
			notes()
			drain()
			flush()
			out.close()
			x.setInputStats(app, build, last)
			return
		case <-letGo:
			stopFor()
		case q := <-x.lateCh:
			silence(time.Now()) // the keys are let go before the refusal is answered
			late(q.m)
		case q := <-x.inputCh:
			m := q.m
			x.mayHold.Store(true) // before the look at the context (sayMoved)
			if x.ctx.Err() != nil {
				app.Stop() // the stop came first: nothing queued is applied after it
			}
			// So with the other two: select picks any of what is ready.
			if isClosed(letGo) {
				refuse(m)
				stopFor()
				continue
			}
			select {
			case <-x.releaseCh:
				refuse(m)
				released()
				continue
			default:
			}
			silences := x.line.silences(time.Now()) // before the look at the line: a silence that begins after it counts
			if silence(time.Now()) {
				late(m)
				continue
			}
			// The console is gone: watchConsole ends the session in a moment, and until then nothing is sent. A
			// wait may have ended for this just now, and the rest of its shortcut is a letter.
			if cfg.HasConsole != nil && !cfg.HasConsole() {
				refuse(m)
				continue
			}
			if _, waits = input.Header(m); waits < cutTo && ofShortcut(m) {
				refuse(m)
				continue
			}
			pre := keyfield.NotKnown
			// The focused element is asked only on the user's desktop: on the secure desktop every
			// field is a password field (below), and what has the focus there is not ours to read.
			asks := probe != nil && x.ctx.Err() == nil && typesInto(x.key, x.start.Session, m) && !app.Holding(time.Now()) && inj.Desktop() == "Default"
			if asks {
				pre = probe.Field() // before the key goes in: a Tab moves the focus
			}
			var before uint32
			// A copy key typed on the secure desktop copies nothing of the user's: it is never a mark.
			isCopy := clipSeq != nil && x.ctx.Err() == nil && !app.OnSecureDesktop() && copyKeyDown(x.key, x.start.Session, m)
			if isCopy {
				before = clipSeq() // before the key goes in: the application copies after it
			}
			now := time.Now()
			var ch byte
			var seq uint64
			var res input.Result
			var ev input.Event
			look(now, func() { ch, seq, res, ev = app.ApplyCame(m, now, q.came) })
			if asks && ev.Kind == input.KindText {
				// A text may have waited (input.Late), and a click before it moved the keyboard meanwhile, perhaps
				// into a password box: the stricter of the field before and the field after.
				post := keyfield.NotKnown
				if inj.Desktop() == "Default" {
					post = probe.Field()
				}
				pre = keyfield.Stricter(pre, post)
			}
			if isCopy && res == input.Applied && ch == input.ChanIn {
				mark = copyMark{seq: seq, clip: before, at: now}
			}
			if res == input.Applied && (ev.Kind == input.KindMove || ev.Kind == input.KindButton || ev.Kind == input.KindWheel) {
				x.lookAt(int(ev.X), int(ev.Y))
			}
			if res == input.Stopped && !app.Stopped() {
				if to := x.pageLetGo.Load(); to > seq {
					cutTo = to
				}
			}
			notes() // a release this message caused (a desktop change) comes before its answer
			f := ackField(&fields, ev, res, fieldOn(app.OnSecureDesktop(), pre))
			if res == input.Pending && ev.Kind == input.KindOutput {
				// another screen: looked up in the PC's own list, then asked of the capture
				res = x.askScreen(app, scrV, ev.Output, now)
				app.Counts[res]++
				if app.TakeHoldChange() {
					state(false)
					watchSettle()
				}
			}
			if res == input.Pending {
				o := op{seq: seq, ev: ev, silences: silences}
				if ev.Kind == input.KindClipGet && ev.CopyKey != 0 {
					o.changed = copyChanged(clipSeq, mark, ev.CopyKey, time.Now()) // read now: the helper reads after this
				}
				select {
				case ops <- o:
					continue
				default:
					res = input.Busy
					app.Counts[res]++
				}
			}
			if ch == input.ChanIn && seq != 0 {
				a := input.Ack{Ch: ch, Seq: seq, Result: keyfield.Mark(res, f), Lang: lang()}
				if n, m := app.Partial(); res == input.InjectFailed && m > 0 {
					a.N, a.Of = uint16(n), uint16(m)
				}
				acks = input.AppendAck(acks, a)
				if len(acks) >= 64*input.AckLen {
					flush()
				}
			}
			if app.TakeHoldChange() || res == input.SecureDesktop || res == input.StaleGen || app.OnSecureDesktop() {
				state(false)
				watchSettle()
			}
			checkPic(now)
		case sz := <-x.resizeCh:
			resized(sz)
		case m := <-x.screenCh:
			shown(m)
		case m := <-x.listCh:
			// The list changed (or this is the session's first): the same screen at the same
			// place is in the picture, no generation moves.
			if listIsOld(scrV, m.v) {
				x.count(func(s *Stats) { s.ScreenOldLists++ })
				continue
			}
			if !scrSaid {
				// the frame the session's picture starts at (the first list), or, when that
				// word was overtaken by a newer list, a later frame of the same screen
				scrTS, scrSaid = m.ts, true
			}
			if !m.first {
				scrWhy = screens.WhyChanged
			}
			scrV = m.v
			if listed(scrV) {
				app.SeeScreen(screenOf(scrV))
			}
			if t := screenText(scrV, scrTS, scrWhy, picW, picH); t != "" {
				outText = t
			}
			state(false)
		case <-again:
			// once more, in case the first note was dropped on the way: without it the page
			// never learns the size, sends no click, and so never hears a stale answer either
			again = nil
			state(true)
		case <-x.releaseCh:
			released()
		case d := <-results:
			if cfg.Support != nil && d.res == input.Applied && d.units != nil {
				// The request may have waited, and the helper may have been slow: a prompt or the sign-in
				// screen that came meanwhile, also one that is gone again, keeps the text here.
				now := time.Now()
				look(now, func() { app.Tick(now) })
				app.TakeHoldChange()
				notes()
				checkPic(now)
				state(false)
				watchSettle()
				if app.DesktopName() != "Default" || app.Holding(now) {
					d.res, d.units, d.n = input.SecureDesktop, nil, 0
				}
			}
			if d.res == input.Applied && d.units != nil {
				text := input.AppendClipText(x.key, x.start.Session, d.seq, d.copyKey, d.flags, d.units)
				if out.putText(text, input.Ack{Ch: input.ChanIn, Seq: d.seq, Result: d.res, N: uint16(d.n)}) {
					continue // the writer answers it
				}
				d.res, d.n = input.Busy, 0
			}
			app.Counts[d.res]++
			acks = input.AppendAck(acks, input.Ack{Ch: input.ChanIn, Seq: d.seq, Result: d.res, N: uint16(d.n)})
		case <-fl.C:
			silence(time.Now())
			checkPic(time.Now())
			flush()
		case <-tk.C:
			now := time.Now()
			look(now, func() { app.Tick(now) })
			app.TakeHoldChange()
			x.giveUpSwitch(app, now)
			notes()
			checkPic(now)
			state(false)
			watchSettle()
		case <-settleC:
			settleC = nil
			now := time.Now()
			look(now, func() { app.Tick(now) })
			notes()
			checkPic(now)
			state(false)
		}
	}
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

func (x *sess) setInputStats(app *input.Applier, build string, st pcctl.InputState) {
	res := map[string]uint64{}
	for k, v := range app.Counts {
		res[k.String()] = v
	}
	if n := x.ic.TextsSent.Load(); n > 0 {
		res[input.Applied.String()] += n
	}
	if n := x.ic.TextsStopped.Load(); n > 0 {
		res[input.Stopped.String()] += n
	}
	is := InputStats{Build: build, Rights: x.gs.rightsNow().String(), Received: x.ic.Received.Load(), Overflow: x.ic.Overflow.Load(),
		Releases: x.ic.Releases.Load(), Silences: x.ic.Silences.Load(), Late: x.ic.Late.Load(), AcksLost: x.ic.AcksLost.Load(), Moves: app.Moves, Results: res, Held: app.Held(), Desktop: st.Desktop, Gen: st.Gen,
		SecureApplied: app.SecureApplied, HoldKeyFrames: x.ic.HoldKeys.Load(), HoldPictureLate: x.ic.PictureLate.Load(), Notice: x.notice, SAS: st.SAS}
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
