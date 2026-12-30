// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

func (r *recInj) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// The uplink is dead and the send buffer full, so a write that begins 4.5 s after the
// server's last word blocks for 5 s. The held key is let go at 5 s, not when the write is over (9.5 s).
func TestAHeldKeyIsLetGoAtInputQuietWhileAWriteBlocks(t *testing.T) {
	r := newLoopRig(t)
	wr := r.x.wr
	var from atomic.Int64
	var blocked atomic.Int64
	r.x.wr = func(typ byte, p []byte) error {
		if f := from.Load(); f != 0 && time.Now().UnixNano() >= f && blocked.CompareAndSwap(0, 1) {
			time.Sleep(pcctl.SessionDead)
			blocked.Store(2)
		}
		return wr(typ, p)
	}
	go r.x.inputLoop(320, 180, r.done)
	defer func() { r.x.cancel(nil); <-r.done }()
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	r.waitAcks(t, 1)
	quiet := time.Now()
	r.x.line.begin(quiet)
	from.Store(quiet.Add(4500 * time.Millisecond).UnixNano())
	time.Sleep(time.Until(quiet.Add(4500 * time.Millisecond)))
	r.x.inputCh <- inNow(r.fwd(t, key(0x1F, true))) // its answer is the write that blocks
	for len(r.inj.all()) < 4 {                      // two downs, two ups
		if time.Since(quiet) > InputQuiet+time.Second {
			t.Fatalf("%s after the last word: %v", time.Since(quiet), r.inj.all())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d := time.Since(quiet); d < InputQuiet || d > InputQuiet+300*time.Millisecond {
		t.Fatalf("let go %s after the last word", d)
	}
	if blocked.Load() != 1 {
		t.Fatal("no write was blocked at the release: this tests nothing")
	}
	r.waitAcksWithin(t, 2, 6*time.Second) // and the answer still comes, once the write is over
}

func (r *loopRig) waitAcksWithin(t *testing.T, n int, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); len(r.inAcks()) < n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d answers, want %d", len(r.inAcks()), n)
		}
	}
}

// slowSvc: a service whose first put takes until the test lets it go.
type slowSvc struct {
	clipSvc
	entered, let chan struct{}
	once         sync.Once
	puts, sas    atomic.Int32
}

func (s *slowSvc) ClipFiles(byte, uint32, uint32) input.Result { return s.ClipPut(nil) }
func (s *slowSvc) ClipPut([]uint16) input.Result {
	s.puts.Add(1)
	s.once.Do(func() { close(s.entered); <-s.let })
	return input.Applied
}
func (s *slowSvc) Lock() input.Result { return input.Applied }
func (s *slowSvc) SAS() input.Result  { s.sas.Add(1); return input.Applied }

// A put, a get and a Ctrl+Alt+Del wait behind a slow put when the server goes silent.
// None of them runs, nothing of the clipboard is sent, each is answered "stopped"; the slow one, which ran, is
// answered as it was. (A text already read: TestAWaitingClipboardTextDoesNotLeaveInASilenceOrAfterTheEnd.)
func TestQueuedRequestsDoNotRunInASilence(t *testing.T) {
	r, svc := waitingRig(t)
	var texts atomic.Int32
	wr := r.x.wr
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeClipText {
			texts.Add(1)
		}
		return wr(typ, p)
	}
	go r.x.inputLoop(320, 180, r.done)
	defer func() { r.x.cancel(nil); <-r.done }()
	r.fillRequests(t, svc)
	r.x.line.begin(time.Now().Add(-InputQuiet - time.Second)) // the server's last word was 6 s ago
	close(svc.let)
	got := r.waitAcks(t, 4)
	for i, want := range []input.Result{input.Applied, input.Stopped, input.Stopped, input.Stopped} {
		if a, _ := keyfield.Split(got[i]); a.Result != want {
			t.Fatalf("answer %d: %s, want %s", i, a.Result, want)
		}
	}
	if svc.puts.Load() != 1 || svc.count() != 0 || svc.sas.Load() != 0 || texts.Load() != 0 {
		t.Fatalf("puts %d, gets %d, Ctrl+Alt+Del %d, texts sent %d", svc.puts.Load(), svc.count(), svc.sas.Load(), texts.Load())
	}
}

// waitingRig: a slow put runs, and a put, a get and a Ctrl+Alt+Del wait behind it in the running loop.
func waitingRig(t *testing.T) (*loopRig, *slowSvc) {
	r := newLoopRig(t)
	svc := &slowSvc{clipSvc: clipSvc{units: []uint16{'x'}}, entered: make(chan struct{}), let: make(chan struct{})}
	rights := grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC
	r.gate = input.NewGate(r.x.start.Session, input.IngestKey(r.x.key), byte(rights))
	r.x.gs.rights = rights
	r.x.a.cfg.Service = svc
	r.x.line.begin(time.Now())
	return r, svc
}

func (r *loopRig) fillRequests(t *testing.T, svc *slowSvc) {
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindClipPut, Units: []uint16{'a'}}))
	<-svc.entered
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindClipPut, Units: []uint16{'b'}}))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindClipGet}))
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindSAS}))
	time.Sleep(100 * time.Millisecond) // taken by the loop
}

func (s *slowSvc) onlyTheSlowOneRan(t *testing.T) {
	t.Helper()
	if s.puts.Load() != 1 || s.count() != 0 || s.sas.Load() != 0 {
		t.Fatalf("puts %d, gets %d, Ctrl+Alt+Del %d: want the slow put alone", s.puts.Load(), s.count(), s.sas.Load())
	}
}

// The slow request outlasts the silence. What waited behind it through the silence is
// refused although the line is fresh again; what is asked after that runs.
func TestQueuedRequestsDoNotRunAfterASilenceThatIsOver(t *testing.T) {
	r, svc := waitingRig(t)
	go r.x.inputLoop(320, 180, r.done)
	defer func() { r.x.cancel(nil); <-r.done }()
	r.fillRequests(t, svc)
	now := time.Now()
	r.x.line.begin(now.Add(-InputQuiet - time.Second)) // the server's last word was 6 s ago ...
	r.x.line.heard(now, false)                         // ... the line is back ...
	r.x.line.proved(now)                               // ... and fresh, before the loop looked at it
	if r.x.line.silent(time.Now()) {
		t.Fatal("the silence is not over: this tests nothing")
	}
	close(svc.let)
	got := r.waitAcks(t, 4)
	for i, want := range []input.Result{input.Applied, input.Stopped, input.Stopped, input.Stopped} {
		if a, _ := keyfield.Split(got[i]); a.Result != want {
			t.Fatalf("answer %d: %s, want %s", i, a.Result, want)
		}
	}
	svc.onlyTheSlowOneRan(t)
	r.x.inputCh <- inNow(r.fwd(t, input.Event{Kind: input.KindClipGet}))
	if a, _ := keyfield.Split(r.waitAcks(t, 5)[4]); a.Result != input.Applied || svc.count() != 1 {
		t.Fatalf("a request made after the silence: %s, gets %d", a.Result, svc.count())
	}
}

// ... and the session ends (a revoke too) while they wait: none runs, each is answered "stopped".
func TestQueuedRequestsDoNotRunAfterTheEnd(t *testing.T) {
	for name, cause := range map[string]error{"end": errors.New("stopped by the server"), "revoke": asRevoke(errors.New("stopped by the server"))} {
		r, svc := waitingRig(t)
		go r.x.inputLoop(320, 180, r.done)
		r.fillRequests(t, svc)
		r.x.cancel(cause)
		<-r.done
		close(svc.let)
		time.Sleep(100 * time.Millisecond) // the time they would run in
		svc.onlyTheSlowOneRan(t)
		if n := r.results()[input.Stopped]; n != 3 {
			t.Fatalf("%s: %d answered stopped, want 3 (%v)", name, n, r.results())
		}
	}
}

// heldInj: a key-down takes until the test lets it go.
type heldInj struct {
	*recInj
	entered, let chan struct{}
	once         sync.Once
}

func (h *heldInj) Key(s uint16, e, d bool) error {
	h.once.Do(func() { close(h.entered); <-h.let })
	return h.recInj.Key(s, e, d)
}

// ... also when the input loop is inside a call to Windows and has not seen the end yet.
func TestQueuedRequestsDoNotRunAfterTheEndWhileTheLoopIsBusy(t *testing.T) {
	r, svc := waitingRig(t)
	inj := &heldInj{recInj: r.inj, entered: make(chan struct{}), let: make(chan struct{})}
	r.x.a.cfg.NewInjector = func() (input.Injector, error) { return inj, nil }
	go r.x.inputLoop(320, 180, r.done)
	r.fillRequests(t, svc)
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	<-inj.entered
	r.x.cancel(nil)
	close(svc.let)
	time.Sleep(100 * time.Millisecond) // the time they would run in
	svc.onlyTheSlowOneRan(t)
	close(inj.let)
	<-r.done
	svc.onlyTheSlowOneRan(t)
}

// Only the uplink is dead, so keys still arrive. The first answer that cannot be written
// ends the session: the held key is let go and none of the keys behind it is applied.
func TestNoKeyIsAppliedAfterAFailedWrite(t *testing.T) {
	r := newLoopRig(t)
	broken := errors.New("i/o timeout")
	wr := r.x.wr
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeAck {
			return broken
		}
		return wr(typ, p)
	}
	go r.x.inputLoop(320, 180, r.done)
	defer func() { r.x.cancel(nil); <-r.done }()
	r.x.inputCh <- inNow(r.fwd(t, key(0x1E, true)))
	select {
	case <-r.x.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the session goes on after a failed write")
	}
	for i := 0; i < 20; i++ {
		r.x.inputCh <- inNow(r.fwd(t, key(0x1F, true)))
	}
	<-r.done
	if c := r.inj.all(); !slices.Equal(c, []string{"key 1e true", "key 1e false"}) {
		t.Fatalf("applied %v", c)
	}
	if !errors.Is(context.Cause(r.x.ctx), broken) {
		t.Fatalf("ended with %v", context.Cause(r.x.ctx))
	}
}

// outRig: an outbox whose first write blocks until let is closed.
type outRig struct {
	o        *outbox
	let      chan struct{}
	entered  chan struct{}
	mu       sync.Mutex
	sent     []outMsg
	fail     error // what the blocked write answers
	lastWord int   // writes begun
}

func newOutRig(t *testing.T) *outRig {
	r := &outRig{let: make(chan struct{}), entered: make(chan struct{})}
	x := newLoopRig(t).x
	r.o = newOutbox(x, func(typ byte, p []byte) error {
		r.mu.Lock()
		r.lastWord++
		first := r.lastWord == 1
		r.mu.Unlock()
		if first {
			close(r.entered)
			<-r.let
			if r.fail != nil {
				return r.fail
			}
		}
		r.mu.Lock()
		r.sent = append(r.sent, outMsg{typ: typ, p: append([]byte(nil), p...)})
		r.mu.Unlock()
		return nil
	})
	r.o.putAcks(ackOf(1))
	<-r.entered
	return r
}

func ackOf(seq uint64) []byte {
	return input.AppendAck(nil, input.Ack{Ch: input.ChanIn, Seq: seq, Result: input.Applied})
}

func (r *outRig) seqs() (out []uint64) {
	for _, m := range r.sent {
		if m.typ == pcctl.TypeAck {
			for _, a := range input.ParseAcks(m.p) {
				out = append(out, a.Seq)
			}
		}
	}
	return out
}

func stateOf(gen int, desk string) []byte {
	b, _ := json.Marshal(pcctl.InputState{Gen: uint16(gen), Desktop: desk})
	return b
}

// A full queue: old states of one desktop go, the newest and every change of desktop stay, in order; the
// fifth clipboard text is not taken; every answer arrives, in order.
func TestAFullQueueDropsOnlyWhatMayBeDropped(t *testing.T) {
	r := newOutRig(t)
	ke := &keyEnc{}
	r.o.x.enc = ke
	var want []uint64
	want = append(want, 1)
	for i := 2; i <= 200; i++ {
		desk := "Default"
		if i > 50 && i <= 60 {
			desk = "Winlogon"
		}
		r.o.putAcks(ackOf(uint64(i)))
		r.o.putState(stateOf(i, desk), desk, i == 55)
		want = append(want, uint64(i))
	}
	for i := 1; i <= maxTexts+1; i++ {
		if ok := r.o.putText([]byte{byte(i)}, input.Ack{Ch: input.ChanIn, Seq: uint64(200 + i), Result: input.Applied, N: 1}); ok != (i <= maxTexts) {
			t.Fatalf("text %d taken: %v", i, ok)
		} else if ok {
			want = append(want, uint64(200+i))
		}
	}
	if r.o.x.ctx.Err() != nil {
		t.Fatal("the session was ended")
	}
	close(r.let)
	r.o.close()
	got := r.seqs()
	if len(got) != len(want) {
		t.Fatalf("%d answers written, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("answer %d is for message %d, want %d", i, got[i], want[i])
		}
	}
	var desks []string
	var last pcctl.InputState
	states, texts := 0, 0
	for i, m := range r.sent {
		switch m.typ {
		case pcctl.TypeInputState:
			states++
			if err := json.Unmarshal(m.p, &last); err != nil {
				t.Fatal(err)
			}
			if n := len(desks); n == 0 || desks[n-1] != last.Desktop {
				desks = append(desks, last.Desktop)
			}
		case pcctl.TypeClipText:
			texts++
			if a := input.ParseAcks(r.sent[i+1].p); r.sent[i+1].typ != pcctl.TypeAck || a[0].Seq != uint64(200+texts) || a[0].Result != input.Applied {
				t.Fatalf("after text %d: %+v", texts, a)
			}
		}
	}
	if states > maxStates || last.Gen != 200 || len(desks) != 3 || texts != maxTexts {
		t.Fatalf("%d states, the last of generation %d, desktops %v, %d texts", states, last.Gen, desks, texts)
	}
	if len(ke.ats) != 1 {
		t.Fatalf("%d key frames asked for, want the one of the state that was dropped", len(ke.ats))
	}
	if n := r.o.x.ic.AcksLost.Load(); n != 0 {
		t.Fatalf("%d answers counted as lost", n)
	}
}

// The first state of a desktop stays ahead of the answers to what was applied there,
// however many states of it follow, and the changes of desktop maxStates makes room for all fit.
func TestADesktopChangeStaysAheadOfItsAnswers(t *testing.T) {
	r := newOutRig(t)
	put := func(gen int, desk string) { r.o.putState(stateOf(gen, desk), desk, false) }
	put(1, "Default")
	put(2, "Winlogon")
	r.o.putAcks(ackOf(2))
	for i := 3; i <= 100; i++ {
		put(i, "Winlogon")
	}
	r.o.putAcks(ackOf(3))
	r.o.mu.Lock()
	r.o.dropOldStatesLocked() // the queue may be a little under its limit now
	r.o.mu.Unlock()
	close(r.let)
	r.o.close()
	var got []int // a state's generation, or minus an answer's sequence number
	for _, m := range r.sent {
		var st pcctl.InputState
		if m.typ == pcctl.TypeAck {
			got = append(got, -int(input.ParseAcks(m.p)[0].Seq))
		} else if err := json.Unmarshal(m.p, &st); err != nil {
			t.Fatal(err)
		} else {
			got = append(got, int(st.Gen))
		}
	}
	if want := []int{-1, 1, 2, -2, 100, -3}; !slices.Equal(got, want) {
		t.Fatalf("written %v, want %v", got, want)
	}

	r = newOutRig(t)
	for i := 0; i < maxStates/2; i++ {
		for k := 0; k < 5; k++ {
			put(i, []string{"Default", "Winlogon"}[i%2])
		}
	}
	if r.o.x.ctx.Err() != nil {
		t.Fatalf("%d changes of desktop ended the session", maxStates/2)
	}
	close(r.let)
	r.o.close()
}

// Too many answers waiting: none is dropped, the session ends.
func TestTooManyAnswersWaitingEndTheSession(t *testing.T) {
	r := newOutRig(t)
	batch := bytes.Repeat(ackOf(2), ackBatch)
	for i := 0; i < maxAcks/ackBatch; i++ {
		r.o.putAcks(batch)
	}
	if r.o.x.ctx.Err() != nil {
		t.Fatal("ended with room left")
	}
	r.o.putAcks(ackOf(3))
	if r.o.x.ctx.Err() == nil {
		t.Fatal("over the limit and the session goes on")
	}
	close(r.let)
	r.o.close()
	if n := len(r.seqs()); n != maxAcks+2 {
		t.Fatalf("%d answers written, want %d", n, maxAcks+2)
	}
}

// The connection fails in the middle of a write: nothing is written after it, and every answer that did not
// go out is counted.
func TestAnswersABrokenConnectionDidNotTakeAreCounted(t *testing.T) {
	r := newOutRig(t)
	r.fail = errors.New("i/o timeout")
	r.o.putAcks(append(ackOf(2), ackOf(3)...))
	r.o.putText([]byte{1}, input.Ack{Ch: input.ChanIn, Seq: 4, Result: input.Applied, N: 1})
	close(r.let)
	<-r.o.done
	r.o.putAcks(ackOf(5))
	r.o.close()
	if r.o.x.ctx.Err() == nil || !errors.Is(context.Cause(r.o.x.ctx), r.fail) {
		t.Fatalf("the session goes on after a failed write (cause %v)", context.Cause(r.o.x.ctx))
	}
	if n := r.o.x.ic.AcksLost.Load(); n != 5 || len(r.sent) != 0 {
		t.Fatalf("%d answers lost, want 5; %d messages written after the failure", n, len(r.sent))
	}
}

// A clipboard text that waits behind a blocked write when the server goes silent, or when the session ends,
// does not leave the PC: its request is answered "stopped".
func TestAWaitingClipboardTextDoesNotLeaveInASilenceOrAfterTheEnd(t *testing.T) {
	for name, stop := range map[string]func(*sess){
		"silence": func(x *sess) { x.line.begin(time.Now().Add(-InputQuiet - time.Second)) },
		"end":     func(x *sess) { x.cancel(nil) },
	} {
		r := newOutRig(t)
		r.o.putText([]byte{1}, input.Ack{Ch: input.ChanIn, Seq: 2, Result: input.Applied, N: 1})
		stop(r.o.x)
		close(r.let)
		r.o.close()
		if len(r.sent) != 2 || r.sent[1].typ != pcctl.TypeAck {
			t.Fatalf("%s: written %+v", name, r.sent)
		}
		if a := input.ParseAcks(r.sent[1].p)[0]; a.Seq != 2 || a.Result != input.Stopped || a.N != 0 {
			t.Fatalf("%s: answered %+v", name, a)
		}
	}
}
