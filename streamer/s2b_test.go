// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// switchInj: a recInj whose input desktop the test moves (a sign-in box or UAC prompt coming up).
type switchInj struct {
	recInj
	dmu  sync.Mutex
	desk string
}

func (s *switchInj) Desktop() string { s.dmu.Lock(); defer s.dmu.Unlock(); return s.desk }
func (s *switchInj) set(d string)    { s.dmu.Lock(); s.desk = d; s.dmu.Unlock() }

// keyEnc: an encoder that only records when a key frame was asked for.
type keyEnc struct {
	media.Encoder
	mu  sync.Mutex
	ats []time.Time
}

func (k *keyEnc) RequestKeyFrame() { k.mu.Lock(); k.ats = append(k.ats, time.Now()); k.mu.Unlock() }

// Secure-screen input in the loop: with the secure desktop allowed, a key typed on Winlogon is refused in
// the settle time and after it until a click names the new picture, then applied there, every key a
// password field, and the probe never asked; the page is told "dropped" (wait), then "click", then
// nothing, and the end of the settle time reaches it when it happens, not at the next tick.
func TestTypesOnWinlogonAfterTheSettleAndAClickAndLogsDots(t *testing.T) {
	r := newLoopRig(t)
	si := &switchInj{desk: "Default"}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return si, nil }
	r.x.a.cfg.SecureDesktops = []string{"Winlogon"}
	fp := &fakeProbe{inj: &si.recInj, answer: keyfield.Clear}
	r.x.a.cfg.KeyField = fp
	type seen struct {
		st pcctl.InputState
		at time.Time
	}
	var smu sync.Mutex
	var states []seen
	r.x.wr = func(typ byte, p []byte) error {
		switch typ {
		case pcctl.TypeAck:
			r.mu.Lock()
			r.acks = append(r.acks, input.ParseAcks(p)...)
			r.mu.Unlock()
		case pcctl.TypeInputState:
			var st pcctl.InputState
			if json.Unmarshal(p, &st) == nil {
				smu.Lock()
				states = append(states, seen{st, time.Now()})
				smu.Unlock()
			}
		}
		return nil
	}
	ke := &keyEnc{}
	r.x.enc = ke
	go r.x.inputLoop(320, 180, r.done)

	// On Default: applied, the probe asked, its answer kept.
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, false)))
	r.waitAcks(t, 2)

	// The sign-in box comes up: inside the settle the key is refused (a dot); after it, still refused
	// until a click on the new picture (generation 2); then applied (dots). The capture follows at
	// once (its first picture of Winlogon inside the settle), so the hold goes on to click on time.
	si.set("Winlogon")
	r.x.inputCh <- inNow(r.fwd(t, key(0x1F, true)))
	r.waitAcks(t, 3)
	r.x.notePicture(&deskSrc{desk: "Winlogon"})
	time.Sleep(input.SecureSettle + 300*time.Millisecond)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1F, false)))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindButton, Gen: 2, X: 10, Y: 10, Button: input.BtnLeft, Down: true}))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindButton, Gen: 2, X: 10, Y: 10, Button: input.BtnLeft}))
	r.x.inputCh <- inNow(r.fwd(t, key(0x20, true)))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindText, Units: []uint16{'p', 'w'}}))
	acks := r.waitAcks(t, 8)
	r.x.cancel(nil)
	<-r.done

	want := []struct {
		res input.Result
		f   keyfield.Field
	}{
		{input.Applied, keyfield.Clear}, {input.Applied, keyfield.Clear},
		{input.SecureDesktop, keyfield.Secret}, {input.SecureDesktop, keyfield.Secret},
		{input.Applied, keyfield.NotKnown}, {input.Applied, keyfield.NotKnown},
		{input.Applied, keyfield.Secret}, {input.Applied, keyfield.Secret},
	}
	for i, w := range want {
		plain, f := keyfield.Split(acks[i])
		if plain.Result != w.res || f != w.f {
			t.Fatalf("ack %d: %v %v, want %v %v", i, plain.Result, f, w.res, w.f)
		}
	}
	fp.mu.Lock()
	asked := len(fp.asked)
	fp.mu.Unlock()
	if asked != 2 {
		t.Fatalf("the probe was asked %d times; only the two keys on Default may ask", asked)
	}
	smu.Lock()
	defer smu.Unlock()
	var waitAt, clickAt time.Time
	var open bool
	for _, s := range states {
		switch {
		case s.st.Desktop == "Winlogon" && s.st.Secure && s.st.Hold == input.HoldWait && waitAt.IsZero():
			waitAt = s.at
		case s.st.Desktop == "Winlogon" && !s.st.Secure && s.st.Hold == input.HoldClick && clickAt.IsZero():
			clickAt = s.at
		case s.st.Desktop == "Winlogon" && !s.st.Secure && s.st.Hold == "" && !clickAt.IsZero():
			open = true
		}
	}
	if waitAt.IsZero() || clickAt.IsZero() || !open {
		t.Fatalf("states %+v: want Winlogon wait, then click, then open", states)
	}
	if d := clickAt.Sub(waitAt); d < input.SecureSettle-50*time.Millisecond || d > input.SecureSettle+150*time.Millisecond {
		t.Fatalf("the end of the settle reached the page %v after its start (want about %v)", d, input.SecureSettle)
	}
	r.x.mu.Lock()
	is := r.x.st.Input
	r.x.mu.Unlock()
	if is == nil || is.SecureApplied != 4 { // two buttons, the key, the text
		t.Fatalf("secure_applied: %+v", is)
	}
	// The hold went from wait to click once: one key frame asked, so a still secure screen
	// still sends the page a picture received after the click note.
	if is.HoldKeyFrames != 1 {
		t.Fatalf("hold_key_frames %d, want 1", is.HoldKeyFrames)
	}
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if len(ke.ats) != 1 || ke.ats[0].Before(clickAt) {
		t.Fatalf("key frames asked at %v; want one, after the click note (%v)", ke.ats, clickAt)
	}
}

// Without SecureDesktops (the view-only build, or a build that does not type there) Winlogon stays refused for good.
func TestWithoutSecureDesktopsWinlogonStaysRefused(t *testing.T) {
	r := newLoopRig(t)
	si := &switchInj{desk: "Winlogon"}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return si, nil }
	go r.x.inputLoop(320, 180, r.done)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	time.Sleep(input.SecureSettle + 100*time.Millisecond)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, false)))
	acks := r.waitAcks(t, 2)
	r.x.cancel(nil)
	<-r.done
	for _, a := range acks {
		plain, f := keyfield.Split(a)
		if plain.Result != input.SecureDesktop || f != keyfield.Secret {
			t.Fatalf("%v %v", plain.Result, f)
		}
	}
	if len(si.calls) != 0 {
		t.Fatalf("typed: %v", si.calls)
	}
}

// closingInj: an injector that says when it is closed, and what it was asked after that.
type closingInj struct {
	recInj
	cmu    sync.Mutex
	closed int
	after  int
}

func (c *closingInj) Close() { c.cmu.Lock(); c.closed++; c.cmu.Unlock() }
func (c *closingInj) Key(s uint16, e, d bool) error {
	c.cmu.Lock()
	if c.closed > 0 {
		c.after++
	}
	c.cmu.Unlock()
	return c.recInj.Key(s, e, d)
}

// The injector (its locked thread and its desktop handle) ends with the session, once, after the
// session's own key-ups.
func TestTheInjectorIsClosedWhenTheSessionEnds(t *testing.T) {
	r := newLoopRig(t)
	ci := &closingInj{}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return ci, nil }
	go r.x.inputLoop(320, 180, r.done)
	r.x.inputCh <- inNow(r.fwd(t, key(0x2A, true))) // a Shift held: Stop lets it go
	r.waitAcks(t, 1)
	r.x.cancel(nil)
	<-r.done
	ci.cmu.Lock()
	defer ci.cmu.Unlock()
	if ci.closed != 1 || ci.after != 0 {
		t.Fatalf("closed %d, keys after the close %d", ci.closed, ci.after)
	}
	ci.mu.Lock()
	defer ci.mu.Unlock()
	if n := len(ci.calls); n == 0 || ci.calls[n-1] != "key 2a false" {
		t.Fatalf("the held Shift was not let go before the close: %v", ci.calls)
	}
}

// deskSrc: a capture that says which desktop it is attached to (as screen.Source does); the tests
// call notePicture with it as the capture loop does for each picture the capture hands out.
type deskSrc struct{ desk string }

func (d *deskSrc) Name() string                             { return "desk" }
func (d *deskSrc) Size() (int, int)                         { return 320, 180 }
func (d *deskSrc) Next(time.Duration) (*media.Frame, error) { return nil, nil }
func (d *deskSrc) Close() error                             { return nil }
func (d *deskSrc) CaptureDesktop() string                   { return d.desk }

// A desktop change the capture does not follow (Desktop Duplication cannot be rebuilt on the sign-in
// screen: the capture hands out nothing, or still pictures of the old desktop, and the encoder sends
// the old picture again): the hold stays wait, no click is asked and no key frame is asked, at 1 s,
// 3 s and 6 s; a click naming the new generation is refused. The first picture of the new desktop
// moves the hold to click with exactly one key frame, asked after the click note; the PC's log says
// the settle ended first and when the picture came.
func TestTheHoldWaitsForAPictureOfTheNewDesktop(t *testing.T) {
	r := newLoopRig(t)
	si := &switchInj{desk: "Default"}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return si, nil }
	r.x.a.cfg.SecureDesktops = []string{"Winlogon"}
	var lmu sync.Mutex
	var logs []string
	r.x.a.cfg.Logf = func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	type seen struct {
		st pcctl.InputState
		at time.Time
	}
	var smu sync.Mutex
	var states []seen
	r.x.wr = func(typ byte, p []byte) error {
		switch typ {
		case pcctl.TypeAck:
			r.mu.Lock()
			r.acks = append(r.acks, input.ParseAcks(p)...)
			r.mu.Unlock()
		case pcctl.TypeInputState:
			var st pcctl.InputState
			if json.Unmarshal(p, &st) == nil {
				smu.Lock()
				states = append(states, seen{st, time.Now()})
				smu.Unlock()
			}
		}
		return nil
	}
	ke := &keyEnc{}
	r.x.enc = ke
	def := &deskSrc{desk: "Default"}
	for i := 0; i < 3; i++ {
		r.x.notePicture(def) // pictures of Default before the change
	}
	go r.x.inputLoop(320, 180, r.done)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, false)))
	r.waitAcks(t, 2)

	si.set("Winlogon")
	changed := time.Now()
	r.x.inputCh <- inNow(r.fwd(t, key(0x1F, true))) // the change is noticed here
	r.waitAcks(t, 3)
	stop := make(chan struct{})
	go func() { // the capture still on Default, handing out its pictures now and then
		tk := time.NewTicker(300 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				r.x.notePicture(def)
			}
		}
	}()
	acked := 3
	for _, at := range []time.Duration{time.Second, 3 * time.Second, 6 * time.Second} {
		time.Sleep(time.Until(changed.Add(at + 100*time.Millisecond)))
		smu.Lock()
		for _, s := range states {
			if s.st.Hold == input.HoldClick {
				smu.Unlock()
				t.Fatalf("after %v: the hold said click before a picture of Winlogon: %+v", at, s.st)
			}
		}
		last := states[len(states)-1].st
		smu.Unlock()
		if last.Desktop != "Winlogon" || last.Hold != input.HoldWait || !last.Secure {
			t.Fatalf("after %v: state %+v, want Winlogon, wait, dropped", at, last)
		}
		ke.mu.Lock()
		n := len(ke.ats)
		ke.mu.Unlock()
		if n != 0 {
			t.Fatalf("after %v: %d key frames asked before a picture of Winlogon", at, n)
		}
		r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindButton, Gen: 2, X: 10, Y: 10, Button: input.BtnLeft, Down: true}))
		acked++
		acks := r.waitAcks(t, acked)
		if plain, _ := keyfield.Split(acks[acked-1]); plain.Result != input.SecureDesktop {
			t.Fatalf("after %v: a click on generation 2 was %v", at, plain.Result)
		}
	}
	close(stop)

	r.x.notePicture(&deskSrc{desk: "Winlogon"})
	var clickAt time.Time
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && clickAt.IsZero(); time.Sleep(10 * time.Millisecond) {
		smu.Lock()
		for _, s := range states {
			if s.st.Desktop == "Winlogon" && s.st.Hold == input.HoldClick && !s.st.Secure {
				clickAt = s.at
				break
			}
		}
		smu.Unlock()
	}
	if clickAt.IsZero() {
		t.Fatal("no click after the first picture of Winlogon")
	}
	time.Sleep(100 * time.Millisecond)
	r.x.cancel(nil)
	<-r.done
	ke.mu.Lock()
	ats := append([]time.Time(nil), ke.ats...)
	ke.mu.Unlock()
	if len(ats) != 1 || ats[0].Before(clickAt) {
		t.Fatalf("key frames asked at %v; want one, after the click note (%v)", ats, clickAt)
	}
	r.x.mu.Lock()
	is := r.x.st.Input
	r.x.mu.Unlock()
	if is == nil || is.HoldKeyFrames != 1 || is.HoldPictureLate != 1 {
		t.Fatalf("input stats %+v", is)
	}
	lmu.Lock()
	defer lmu.Unlock()
	var late, came bool
	for _, l := range logs {
		late = late || strings.Contains(l, "has not handed out a picture of \"Winlogon\" yet")
		came = came || strings.Contains(l, "first picture of \"Winlogon\" came")
	}
	if !late || !came {
		t.Fatalf("log %q", logs)
	}
}

// pictureOf: a picture of the new desktop counts when the capture's run on it began after the last
// look that saw the old desktop, or when it came after the change was noticed; never a picture of
// another desktop, never the old run of the same name. A source that cannot name its desktop is
// taken on the count alone.
func TestPictureOf(t *testing.T) {
	w := picWait{desk: "Winlogon", prev: 10, at: 12}
	for _, c := range []struct {
		p    picSeen
		want bool
	}{
		{picSeen{n: 12, from: 11, desk: "Winlogon", named: true}, true}, // followed before the change was noticed
		{picSeen{n: 12, from: 5, desk: "Winlogon", named: true}, false}, // an old run on that name, nothing new
		{picSeen{n: 13, from: 5, desk: "Winlogon", named: true}, true},  // a new picture on it after the change
		{picSeen{n: 20, from: 13, desk: "Default", named: true}, false}, // the capture still on the old desktop
		{picSeen{n: 20, from: 13, desk: "", named: true}, false},        // a capture that does not know where it is
		{picSeen{n: 12, from: 1, named: false}, false},
		{picSeen{n: 13, from: 1, named: false}, true},
	} {
		if got := pictureOf(c.p, w); got != c.want {
			t.Fatalf("%+v: %v, want %v", c.p, got, c.want)
		}
	}
}
