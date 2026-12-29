// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// Input queued before Stop (or before ingest's
// release) must never be applied after it.

type recInj struct {
	mu    sync.Mutex
	downs int
	calls []string
}

func (r *recInj) Desktop() string        { return "Default" }
func (r *recInj) Approve(d string) error { return nil }
func (r *recInj) Key(s uint16, e, d bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d {
		r.downs++
	}
	r.calls = append(r.calls, fmt.Sprintf("key %02x %v", s, d))
	return nil
}
func (r *recInj) Text([]uint16) error                         { return nil }
func (r *recInj) Move(int32, int32) error                     { return nil }
func (r *recInj) Button(byte, bool, bool, int32, int32) error { return nil }
func (r *recInj) Wheel(int16, int16, int32, int32) error      { return nil }
func (r *recInj) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, input.Rect{W: 320, H: 180}, true
}
func (r *recInj) Layout() uint16 { return 0 }
func (r *recInj) Downs() int     { r.mu.Lock(); defer r.mu.Unlock(); return r.downs }

type loopRig struct {
	x    *sess
	inj  *recInj
	seal *input.Sealer
	gate *input.Gate
	done chan struct{}
	mu   sync.Mutex
	acks []input.Ack
}

func newLoopRig(t *testing.T) *loopRig {
	var sid [16]byte
	rand.Read(sid[:])
	key := make([]byte, 32)
	rand.Read(key)
	r := &loopRig{inj: &recInj{}, seal: input.NewSealer(sid, key), done: make(chan struct{})}
	r.gate = input.NewGate(sid, input.IngestKey(key), byte(grant.Input))
	ctx, cancel := context.WithCancelCause(context.Background())
	r.x = &sess{a: &Agent{cfg: Config{NewInjector: func() (input.Injector, error) { return r.inj, nil }}},
		ctx: ctx, cancel: cancel, start: pcctl.Start{Session: sid}, key: key,
		gs:      &grantState{rights: grant.View | grant.Input, expiry: time.Now().Add(time.Hour), skew: time.Minute},
		inputCh: make(chan queued, 256), releaseCh: make(chan struct{}, 1)}
	r.x.wr = func(typ byte, p []byte) error {
		if typ == pcctl.TypeAck {
			r.mu.Lock()
			r.acks = append(r.acks, input.ParseAcks(p)...)
			r.mu.Unlock()
		}
		return nil
	}
	return r
}

// keyDown: a forwarded key-down (A; repeats after the first), as ingest sends it.
func (r *loopRig) keyDown(i int) []byte {
	f := byte(input.FlagDown)
	if i > 0 {
		f |= input.FlagRepeat
	}
	ch, msg := r.seal.Seal(input.Event{Kind: input.KindKey, Flags: f, Scan: input.Codes["KeyA"].Scan})
	fwd, _, _, res := r.gate.Check(ch, msg, time.Now())
	if fwd == nil {
		panic(res.String())
	}
	return fwd
}

func (r *loopRig) results() map[input.Result]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := map[input.Result]int{}
	for _, a := range r.acks {
		if a.Ch == input.ChanIn {
			m[a.Result]++
		}
	}
	return m
}

// Stop arrived with 30 keys still queued. Before the fix the loop chose at
// random between Stop and the queue, so it applied queued keys after Stop in
// about half of the runs. Now nothing queued is applied, and each queued key
// is answered "stopped" (the key log says so instead of "no_answer").
func TestNothingQueuedIsAppliedAfterStop(t *testing.T) {
	for run := 0; run < 20; run++ {
		r := newLoopRig(t)
		for i := 0; i < 30; i++ {
			r.x.inputCh <- inNow(r.keyDown(i))
		}
		r.x.cancel(fmt.Errorf("stopped by the server"))
		go r.x.inputLoop(320, 180, r.done)
		<-r.done
		if d := r.inj.Downs(); d != 0 {
			t.Fatalf("run %d: %d queued key-downs applied after Stop", run, d)
		}
		if got := r.results()[input.Stopped]; got != 30 {
			t.Fatalf("run %d: %d answered stopped, want 30 (%v)", run, got, r.results())
		}
	}
}

// Ingest's release came (it precedes Stop on the wire, closeInput). Before
// the fix a key that arrived after the release was handled was still applied
// (and so was anything still queued). Now the loop lets go, refuses what is
// queued and accepts nothing more.
func TestNothingIsAppliedAfterTheServersRelease(t *testing.T) {
	r := newLoopRig(t)
	r.x.releaseCh <- struct{}{}
	go r.x.inputLoop(320, 180, r.done)
	deadline := time.Now().Add(2 * time.Second)
	for len(r.x.releaseCh) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		r.x.inputCh <- inNow(r.keyDown(i))
	}
	time.Sleep(150 * time.Millisecond) // the flush ticker is 20 ms
	r.x.cancel(nil)
	<-r.done
	if d := r.inj.Downs(); d != 0 {
		t.Fatalf("%d key-downs applied after the server's release", d)
	}
	if got := r.results()[input.Stopped]; got != 5 {
		t.Fatalf("answered stopped %d, want 5 (%v)", got, r.results())
	}
}
