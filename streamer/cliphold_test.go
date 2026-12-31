// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// The clipboard and the secure desktop (sign-in, lock, a permission prompt):
// a copy key applied there is never a copy mark, and after the way back to
// the user's desktop no put or get is applied until the click that ends the
// hold.

// holdSvc: a clipSvc that counts the puts too.
type holdSvc struct {
	clipSvc
	pmu  sync.Mutex
	puts [][]uint16
	// onGet: what happens at the PC while the helper reads
	onGet func()
	// onFiles: the same while a paste of files is put there
	onFiles func()
}

func (h *holdSvc) ClipGet() ([]uint16, uint32, input.Result) {
	if h.onGet != nil {
		h.onGet()
	}
	return h.clipSvc.ClipGet()
}

func (h *holdSvc) ClipFiles(what byte, paste, count uint32) input.Result {
	if h.onFiles != nil {
		h.onFiles()
	}
	return h.ClipPut([]uint16{uint16(what), uint16(paste), uint16(count)})
}
func (h *holdSvc) ClipPut(u []uint16) input.Result {
	h.pmu.Lock()
	h.puts = append(h.puts, append([]uint16(nil), u...))
	h.pmu.Unlock()
	return input.Applied
}
func (h *holdSvc) putCount() int { h.pmu.Lock(); defer h.pmu.Unlock(); return len(h.puts) }

type holdRig struct {
	*proofRig
	si  *switchInj
	svc *holdSvc
}

// newHoldRig: a session with input and both clipboard rights on a PC that
// types on Winlogon, its input desktop moved by the test.
func newHoldRig(t *testing.T, change ...func(*Config)) *holdRig {
	t.Helper()
	return newHoldRigFor(t, grant.View|grant.Input|grant.ClipToPC|grant.ClipFromPC, change...)
}

func newHoldRigFor(t *testing.T, rights grant.Rights, change ...func(*Config)) *holdRig {
	t.Helper()
	svc := &holdSvc{clipSvc: clipSvc{units: []uint16{'p', 'w'}}}
	r := &holdRig{proofRig: &proofRig{loopRig: newLoopRig(t), svc: &svc.clipSvc}, si: &switchInj{desk: "Default"}, svc: svc}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return r.si, nil }
	r.x.a.cfg.SecureDesktops = []string{"Winlogon"}
	r.gate = input.NewGate(r.x.start.Session, input.IngestKey(r.x.key), byte(rights))
	r.x.gs.rights = rights
	r.x.a.cfg.Service = svc
	r.clipSeq.Store(100)
	r.x.a.cfg.ClipSeq = func() uint32 { return r.clipSeq.Load() }
	for _, f := range change {
		f(&r.x.a.cfg)
	}
	wr := r.x.wr
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeClipText {
			if a, ok := input.ParseClipText(p); ok {
				r.tmu.Lock()
				r.texts = append(r.texts, a)
				r.tmu.Unlock()
			}
		}
		return wr(typ, p)
	}
	go r.x.inputLoop(320, 180, r.done)
	t.Cleanup(func() { r.x.cancel(nil); <-r.done })
	return r
}

// result: the answer to message seq on "in" (waits for it).
func (r *holdRig) result(t *testing.T, seq uint64) input.Result {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, a := range r.inAcks() {
			if a.Seq == seq {
				pl, _ := keyfield.Split(a)
				if pl.Result != input.Pending {
					return pl.Result
				}
			}
		}
	}
	t.Fatalf("no answer for message %d", seq)
	return 0
}

// moveTo: the input desktop changes, the change is noticed, the capture hands
// out a picture of the new desktop and the settle time passes. The hold then
// waits for the click.
func (r *holdRig) moveTo(t *testing.T, desk string) {
	t.Helper()
	r.si.set(desk)
	if res := r.result(t, r.key(t, "KeyA", true)); res != input.SecureDesktop { // noticed here
		t.Fatalf("the key that met the change: %s", res)
	}
	r.x.notePicture(&deskSrc{desk: desk})
	time.Sleep(input.SecureSettle + 200*time.Millisecond)
}

func (r *holdRig) click(t *testing.T, gen uint16) {
	t.Helper()
	d := r.send(t, input.Event{Kind: input.KindButton, Gen: gen, X: 10, Y: 10, Button: input.BtnLeft, Down: true})
	r.send(t, input.Event{Kind: input.KindButton, Gen: gen, X: 10, Y: 10, Button: input.BtnLeft})
	if res := r.result(t, d); res != input.Applied {
		t.Fatalf("click naming generation %d: %s", gen, res)
	}
}

// A Ctrl+C applied on the sign-in screen copies nothing of the user's. Back
// on the user's desktop, after the click, a get naming that C inside the
// three seconds proves nothing, although the user's clipboard changed in the
// meantime: no text, and the clipboard is not read.
func TestCopyKeyAppliedOnTheSecureDesktopIsNeverAMark(t *testing.T) {
	managedAndSupport(t, copyKeyAppliedOnTheSecureDesktopIsNeverAMark)
}

func copyKeyAppliedOnTheSecureDesktopIsNeverAMark(t *testing.T, r *holdRig) {
	r.key(t, "KeyA", true) // on the user's desktop first
	r.result(t, r.key(t, "KeyA", false))

	r.moveTo(t, "Winlogon")
	r.click(t, 2)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true)
	r.key(t, "KeyC", false)
	r.key(t, "ControlLeft", false)
	if res := r.result(t, k); res != input.Applied {
		t.Fatalf("the C on Winlogon: %s (the test needs it applied there)", res)
	}
	if res := r.result(t, r.send(t, input.Event{Kind: input.KindClipGet, CopyKey: k})); res != input.SecureDesktop {
		t.Fatalf("a get on Winlogon: %s", res)
	}

	r.moveTo(t, "Default") // the user signed in
	r.clipSeq.Add(1)       // and something there put text on the clipboard
	r.click(t, 3)
	a := r.get(t, k)
	if !noText(a) || a.CopyKey != k {
		t.Fatalf("a C applied on Winlogon proved a copy on the user's desktop: %+v", a)
	}
	if n := r.svc.count(); n != 0 {
		t.Fatalf("the clipboard was read %d times", n)
	}
}

// Back on the user's desktop, before the click: the technician may still see
// the picture of the sign-in box and paste a password for it. Nothing lands
// on the user's clipboard and nothing is read from it; after the click both
// work again.
func TestNoClipboardBetweenTheWayBackAndTheClick(t *testing.T) {
	managedAndSupport(t, noClipboardBetweenTheWayBackAndTheClick)
}

func noClipboardBetweenTheWayBackAndTheClick(t *testing.T, r *holdRig) {
	r.key(t, "KeyA", true) // on the user's desktop first
	r.result(t, r.key(t, "KeyA", false))
	r.moveTo(t, "Winlogon")
	r.moveTo(t, "Default")
	put := r.send(t, input.Event{Kind: input.KindClipPut, Units: []uint16{'s', 'e', 'c', 'r', 'e', 't'}})
	if res := r.result(t, put); res != input.SecureDesktop {
		t.Fatalf("a put before the click: %s", res)
	}
	if res := r.result(t, r.send(t, input.Event{Kind: input.KindClipGet})); res != input.SecureDesktop {
		t.Fatalf("a get before the click: %s", res)
	}
	time.Sleep(100 * time.Millisecond)
	if n := r.svc.putCount(); n != 0 {
		t.Fatalf("%d puts reached the PC's clipboard before the click", n)
	}
	if n := r.svc.count(); n != 0 {
		t.Fatalf("the clipboard was read %d times before the click", n)
	}
	r.tmu.Lock()
	n := len(r.texts)
	r.tmu.Unlock()
	if n != 0 {
		t.Fatalf("%d clipboard answers left the PC before the click", n)
	}

	r.click(t, 3)
	if res := r.result(t, r.send(t, input.Event{Kind: input.KindClipPut, Units: []uint16{'o', 'k'}})); res != input.Applied {
		t.Fatalf("a put after the click: %s", res)
	}
	if n := r.svc.putCount(); n != 1 {
		t.Fatalf("%d puts after the click, want 1", n)
	}
	if a := r.get(t, 0); len(a.Units) != 2 {
		t.Fatalf("a get after the click: %+v", a)
	}
}

// A prompt that comes while the helper reads: in a support session the text stays on the PC, also when the
// prompt is gone again by then (the hold waits for a click). A managed PC still sends it.
func TestAPromptDuringAGetKeepsTheText(t *testing.T) {
	for _, c := range []struct {
		name    string
		support bool
		gone    bool
		want    input.Result
	}{{"support", true, false, input.SecureDesktop}, {"support, gone again", true, true, input.SecureDesktop}, {"managed", false, false, input.Applied}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var r *holdRig
			ready := make(chan struct{})
			change := []func(*Config){func(cfg *Config) {
				cfg.Service.(*holdSvc).onGet = func() {
					<-ready
					r.si.set("Winlogon")
					if c.gone {
						time.Sleep(1300 * time.Millisecond) // the loop looks once a second
						r.si.set("Default")
					}
				}
			}}
			if c.support {
				change = append(change, asSupport(inSession1))
			}
			r = newHoldRig(t, change...)
			close(ready)
			if res := r.result(t, r.send(t, input.Event{Kind: input.KindClipGet})); res != c.want {
				t.Errorf("the get: %s, want %s", res, c.want)
			}
			r.tmu.Lock()
			defer r.tmu.Unlock()
			if sent := len(r.texts) != 0; sent != (c.want == input.Applied) {
				t.Errorf("%d texts left the PC", len(r.texts))
			}
		})
	}
}

// A lock or a prompt that comes while the PC puts a paste on the clipboard, which may take 20 s: the answer is not "applied",
// so the page presses no Ctrl+V, also when the prompt is gone again by then.
func TestAPromptWhileAPasteIsPutIsNotApplied(t *testing.T) {
	for _, c := range []struct {
		name string
		desk []string
		want input.Result
	}{{"nothing came", nil, input.Applied}, {"a prompt", []string{"Winlogon"}, input.SecureDesktop}, {"a prompt, gone again", []string{"Winlogon", "Default"}, input.SecureDesktop}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var r *holdRig
			ready := make(chan struct{})
			r = newHoldRigFor(t, grant.View|grant.Input|grant.ClipToPC|grant.Files, func(cfg *Config) {
				cfg.Service.(*holdSvc).onFiles = func() {
					<-ready // r is set
					for i, d := range c.desk {
						if i > 0 {
							time.Sleep(1300 * time.Millisecond) // the loop looks once a second
						}
						r.si.set(d)
					}
				}
			})
			close(ready)
			if res := r.result(t, r.send(t, input.Event{Kind: input.KindClipFiles, What: input.PasteFiles, Paste: 1, Count: 1})); res != c.want {
				t.Errorf("%s, want %s", res, c.want)
			}
			if r.svc.putCount() != 1 {
				t.Error("the test needs it asked")
			}
		})
	}
}

// managedAndSupport: the same rule on a managed PC and in a support session.
func managedAndSupport(t *testing.T, f func(*testing.T, *holdRig)) {
	t.Run("managed", func(t *testing.T) { t.Parallel(); f(t, newHoldRig(t)) })
	t.Run("support", func(t *testing.T) { t.Parallel(); f(t, newHoldRig(t, asSupport(inSession1))) })
}
