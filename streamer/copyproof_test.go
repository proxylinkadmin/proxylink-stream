// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// The PC's proof that the technician's Ctrl+C or Ctrl+X copied: a get that
// names the C/X key-down's sequence number is answered with text ONLY when the clipboard's sequence number changed after that key went
// in; otherwise with no text, and the helper is never asked.

type clipSvc struct {
	mu    sync.Mutex
	gets  int
	units []uint16
	// is: the clipboard's number while it is open; nil: not known
	is  func() uint32
	res input.Result
}

func (c *clipSvc) num() uint32 {
	if c.is == nil {
		return 0
	}
	return c.is()
}

func (*clipSvc) SessionStart([grant.NonceLen]byte, [grant.BoxLen]byte, string, []byte) string {
	return "shown"
}
func (*clipSvc) SessionEnd(bool) {}
func (*clipSvc) Renew([grant.NonceLen]byte, [grant.BoxLen]byte, []byte) input.Result {
	return input.Applied
}
func (*clipSvc) SAS() input.Result                           { return input.NotInThisBuild }
func (*clipSvc) SASPolicy() string                           { return "unknown" }
func (*clipSvc) Lock() input.Result                          { return input.NotInThisBuild }
func (*clipSvc) ClipPut([]uint16) input.Result               { return input.Applied }
func (*clipSvc) ClipFiles(byte, uint32, uint32) input.Result { return input.Applied }
func (c *clipSvc) ClipGet() ([]uint16, uint32, input.Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gets++
	res := input.Applied
	if c.res != 0 {
		res = c.res
	}
	return append([]uint16(nil), c.units...), c.num(), res
}
func (c *clipSvc) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.gets }

type proofRig struct {
	*loopRig
	svc     *clipSvc
	clipSeq atomic.Uint32
	tmu     sync.Mutex
	texts   []input.ClipAnswer
}

func newProofRig(t *testing.T, withSeq bool, change ...func(*Config)) *proofRig {
	t.Helper()
	r := &proofRig{loopRig: newLoopRig(t), svc: &clipSvc{units: []uint16{'o', 'l', 'd'}}}
	rights := grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC
	r.gate = input.NewGate(r.x.start.Session, input.IngestKey(r.x.key), byte(rights))
	r.x.gs.rights = rights
	r.x.a.cfg.Service = r.svc
	r.clipSeq.Store(100)
	if withSeq {
		r.x.a.cfg.ClipSeq = func() uint32 { return r.clipSeq.Load() }
		r.svc.is = r.x.a.cfg.ClipSeq
	}
	for _, f := range change {
		f(&r.x.a.cfg)
	}
	wr := r.x.wr
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeClipText {
			a, ok := input.ParseClipText(p)
			if !ok || !input.CheckClipText(r.x.key, r.x.start.Session, a) {
				t.Errorf("a clip text that does not parse or check")
			}
			r.tmu.Lock()
			r.texts = append(r.texts, a)
			r.tmu.Unlock()
		}
		return wr(typ, p)
	}
	go r.x.inputLoop(320, 180, r.done)
	t.Cleanup(func() { r.x.cancel(nil); <-r.done })
	return r
}

// send: one message as ingest forwards it; its sequence number on "in".
func (r *proofRig) send(t *testing.T, e input.Event) uint64 {
	t.Helper()
	ch, msg := r.seal.Seal(e)
	fwd, _, seq, res := r.gate.Check(ch, msg, time.Now())
	if fwd == nil {
		t.Fatalf("gate: %s", res)
	}
	r.x.inputCh <- inNow(fwd)
	return seq
}

func (r *proofRig) key(t *testing.T, code string, down bool) uint64 {
	f := byte(0)
	if down {
		f = input.FlagDown
	}
	return r.send(t, input.Event{Kind: input.KindKey, Flags: f, Scan: input.Codes[code].Scan})
}

// answer: the ClipText for get seq (waits for it).
func (r *proofRig) answer(t *testing.T, seq uint64) input.ClipAnswer {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		r.tmu.Lock()
		for _, a := range r.texts {
			if a.Seq == seq {
				r.tmu.Unlock()
				return a
			}
		}
		r.tmu.Unlock()
	}
	t.Fatalf("no clip text for get %d", seq)
	return input.ClipAnswer{}
}

func (r *proofRig) get(t *testing.T, copyKey uint64) input.ClipAnswer {
	return r.answer(t, r.send(t, input.Event{Kind: input.KindClipGet, CopyKey: copyKey}))
}

func noText(a input.ClipAnswer) bool { return a.Flags == 0 && len(a.Units) == 0 }

// Nothing selected: the application copied nothing, the sequence number did
// not move: no text, and the user's clipboard is never read.
func TestCopyKeyNothingSelectedSendsNothing(t *testing.T) {
	r := newProofRig(t, true)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true)
	r.key(t, "KeyC", false)
	for i := 0; i < 4; i++ { // the page asks again for about 2 s
		if a := r.get(t, k); !noText(a) || a.CopyKey != k {
			t.Fatalf("poll %d: %+v", i, a)
		}
	}
	if r.svc.count() != 0 {
		t.Fatalf("the clipboard was read %d times", r.svc.count())
	}
}

// A slow application: the copy lands after the first polls (about 1.5 s):
// those answer no text, the one after the change carries it, proven.
func TestCopyKeySlowApplicationProvenLater(t *testing.T) {
	r := newProofRig(t, true)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyX", true)
	if a := r.get(t, k); !noText(a) {
		t.Fatalf("before the copy: %+v", a)
	}
	r.svc.mu.Lock()
	r.svc.units = []uint16{'n', 'e', 'w'}
	r.svc.mu.Unlock()
	r.clipSeq.Add(1) // the application put its copy on the clipboard
	a := r.get(t, k)
	if a.Flags != input.ClipChanged || a.CopyKey != k || string(rune(a.Units[0])) != "n" {
		t.Fatalf("after the copy: %+v", a)
	}
	if r.svc.count() != 1 {
		t.Fatalf("the clipboard was read %d times, want 1", r.svc.count())
	}
}

// A console: Ctrl+C is an interrupt there and copies nothing. Also: a get that
// names another key (an older one, a repeat, a key that is not C or X) has no
// proof; and without the sequence reader there is never a proof.
func TestCopyKeyConsoleAndOtherKeysHaveNoProof(t *testing.T) {
	r := newProofRig(t, true)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true) // ^C in a console: the program stops, the clipboard stays
	if a := r.get(t, k); !noText(a) {
		t.Fatalf("console: %+v", a)
	}
	r.clipSeq.Add(1) // something else copies later...
	a := r.key(t, "KeyA", true)
	if got := r.get(t, a); !noText(got) {
		t.Fatalf("a key that is not C or X proved a copy: %+v", got)
	}
	k2 := r.key(t, "KeyC", true) // ...a newer copy key moves the mark: the older one proves nothing
	if got := r.get(t, k); !noText(got) {
		t.Fatalf("an older copy key proved a copy: %+v", got)
	}
	if got := r.get(t, k2); !noText(got) {
		t.Fatalf("no change since the newer key: %+v", got)
	}
	if r.svc.count() != 0 {
		t.Fatalf("the clipboard was read %d times", r.svc.count())
	}

	r2 := newProofRig(t, false) // no sequence reader (a fresh rig: the gets' rate is 1 a second, 4 at once)
	// "Copy from PC" (no copy key) is the technician's deliberate act: it reads, as built.
	if got := r2.get(t, 0); got.Flags != 0 || got.CopyKey != 0 || len(got.Units) != 3 {
		t.Fatalf("a plain get: %+v", got)
	}
	r2.key(t, "ControlLeft", true)
	k3 := r2.key(t, "KeyC", true)
	r2.clipSeq.Add(1)
	if got := r2.get(t, k3); !noText(got) {
		t.Fatalf("a proof without a reader: %+v", got)
	}
}

// A copy-key get that arrives later than copyProofAge after its key went in,
// however it was held on the way, proves nothing: a copy the PC user made in
// the meantime is not handed over as the technician's, and the clipboard is
// not read.
func TestCopyKeyGetTooLateProvesNothing(t *testing.T) {
	old := copyProofAge
	copyProofAge = 150 * time.Millisecond
	t.Cleanup(func() { copyProofAge = old }) // runs after the rig's own cleanup stopped the loop
	r := newProofRig(t, true)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true)
	time.Sleep(300 * time.Millisecond)
	r.clipSeq.Add(1) // the PC user copies something (a password) after the window
	if a := r.get(t, k); !noText(a) || a.CopyKey != k {
		t.Fatalf("a late get proved a copy: %+v", a)
	}
	if r.svc.count() != 0 {
		t.Fatalf("the clipboard was read %d times", r.svc.count())
	}
}

func changed(read func() uint32, m copyMark, k uint64, at time.Time) bool {
	is, _ := copyChanged(read, m, k, at)
	return is
}

func TestCopyChangedBounds(t *testing.T) {
	seqv := uint32(7)
	read := func() uint32 { return seqv }
	at := time.Now()
	m := copyMark{seq: 5, clip: 6, at: at}
	if !changed(read, m, 5, at.Add(copyProofAge)) {
		t.Fatal("at the bound: want changed")
	}
	if changed(read, m, 5, at.Add(copyProofAge+time.Millisecond)) {
		t.Fatal("past the bound: want not changed")
	}
	if changed(read, m, 5, at.Add(-time.Millisecond)) {
		t.Fatal("before the key: want not changed")
	}
	if changed(read, copyMark{seq: 5, clip: 6}, 5, at) {
		t.Fatal("no time: want not changed")
	}
}
