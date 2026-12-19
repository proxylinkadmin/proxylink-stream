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
	AcksSent  atomic.Uint64
	ClipBytes atomic.Uint64
}

// InputStats: the session's input counters, in Stats.
type InputStats struct {
	Build    string            `json:"build"` // scancode | none
	Rights   string            `json:"rights"`
	Received uint64            `json:"received"`
	Overflow uint64            `json:"overflow"`
	Releases uint64            `json:"releases"`
	Moves    uint64            `json:"moves_applied"`
	Results  map[string]uint64 `json:"results"`
	Held     int               `json:"held_now"`
	Desktop  string            `json:"desktop"`
	Gen      uint16            `json:"gen"`
	Notice   string            `json:"notice"`
	SAS      string            `json:"sas_policy"`
}

type op struct {
	seq uint64
	ev  input.Event
}

type opDone struct {
	seq   uint64
	res   input.Result
	n     int
	units []uint16
}

// inputLoop owns the Applier: every input message of the session goes
// through it, on this ONE goroutine. SAS and clipboard requests run on a
// second goroutine, one at a time, so a slow helper never holds a key.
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
	// A session whose grant names no input right (a PLSG1 grant: view only) says NOTHING about input
	// to ingest: no input state, no acks, no clipboard text. Ingest asked for none and counts each
	// as input_unexpected (stream/ingest input.go onInputState: `!s.inp.on`); a view-only test
	// session of 2026-12-19 logged exactly one, this loop's first state(true). The loop still runs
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
			if svc != nil {
				switch o.ev.Kind {
				case input.KindSAS:
					d.res = svc.SAS()
				case input.KindClipPut:
					d.res = svc.ClipPut(o.ev.Units)
				case input.KindClipGet:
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
		if len(acks) == 0 {
			return
		}
		if err := send(pcctl.TypeAck, acks); err == nil {
			x.ic.AcksSent.Add(uint64(len(acks) / input.AckLen))
		}
		acks = acks[:0]
	}
	lang := func() uint16 {
		if inj == nil {
			return 0
		}
		return inj.Layout()
	}
	var last pcctl.InputState
	state := func(force bool) {
		st := pcctl.InputState{Desktop: app.DesktopName(), Gen: app.Gen(), Layout: input.LayoutWord(lang()), SAS: sasWord}
		st.Secure = inj != nil && st.Desktop != "Default"
		if force || st != last {
			last = st
			_ = send(pcctl.TypeInputState, st.Marshal())
		}
		x.setInputStats(app, build, st)
	}
	state(true)
	fl := time.NewTicker(20 * time.Millisecond)
	defer fl.Stop()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	// The key log's field (package keyfield): asked BEFORE a key or text is applied, on the
	// session's ack; a key's up and the PC's held_30s release say at least what its down said.
	var probe FieldProbe
	if inj != nil && cfg.KeyField != nil && x.gs.rights&grant.Input != 0 {
		probe = cfg.KeyField
	}
	var fields keyprobe.Tracker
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
	// drain: everything still queued is refused (it arrived before
	// the release or the stop, and must not be applied after it).
	drain := func() {
		for {
			select {
			case m := <-x.inputCh:
				refuse(m)
			default:
				return
			}
		}
	}
	for {
		select {
		case <-x.ctx.Done():
			app.Stop() // releases everything held, then nothing more
			notes()
			drain()
			flush()
			x.setInputStats(app, build, last)
			return
		case m := <-x.inputCh:
			if x.ctx.Err() != nil {
				app.Stop() // the stop came first: nothing queued is applied after it
			}
			pre := keyfield.NotKnown
			if probe != nil && x.ctx.Err() == nil && typesInto(x.key, x.start.Session, m) {
				pre = probe.Field() // before the key goes in: a Tab moves the focus
			}
			now := time.Now()
			ch, seq, res, ev := app.Apply(m, now)
			notes() // a release this message caused (a desktop change) comes before its answer
			f := ackField(&fields, ev, res, pre)
			if res == input.Pending {
				select {
				case ops <- op{seq: seq, ev: ev}:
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
			if res == input.SecureDesktop || res == input.StaleGen {
				state(false)
			}
		case <-x.releaseCh:
			// ingest's release comes only as the session ends (its closeInput,
			// or the page's heartbeat lapsed): let go, refuse what is still
			// queued, and accept nothing more. Stop follows on the wire.
			app.ReleaseFor(input.ReasonServerRelease)
			notes()
			drain()
			app.Stop()
			flush()
		case d := <-results:
			if d.res == input.Applied && d.units != nil {
				_ = send(pcctl.TypeClipText, input.AppendClipText(x.key, x.start.Session, d.seq, d.units))
				x.ic.ClipBytes.Add(uint64(2 * len(d.units)))
			}
			app.Counts[d.res]++
			acks = input.AppendAck(acks, input.Ack{Ch: input.ChanIn, Seq: d.seq, Result: d.res, N: uint16(d.n)})
		case <-fl.C:
			flush()
		case <-tk.C:
			app.Tick(time.Now())
			notes()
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
	is := InputStats{Build: build, Rights: x.gs.rightsNow().String(), Received: x.ic.Received.Load(), Overflow: x.ic.Overflow.Load(),
		Releases: x.ic.Releases.Load(), Moves: app.Moves, Results: res, Held: app.Held(), Desktop: st.Desktop, Gen: st.Gen,
		Notice: x.notice, SAS: st.SAS}
	x.count(func(s *Stats) { s.Input = &is })
}

func (g *grantState) rightsNow() grant.Rights { g.mu.Lock(); defer g.mu.Unlock(); return g.rights }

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

// ackField: the field a message's ack names. Only keys and text carry one; the secure desktop
// never does (nothing was typed there, and what has the focus there is not ours to read); a key's
// up or repeat takes the stricter of its own look and its down's (keyprobe.Tracker); the page's
// release lets go of everything.
func ackField(t *keyprobe.Tracker, ev input.Event, res input.Result, pre keyfield.Field) keyfield.Field {
	if res == input.SecureDesktop {
		pre = keyfield.NotKnown
	}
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
