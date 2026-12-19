// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// A view-only test session of 2026-12-19 (a PLSG1 grant on a PC built with -tags input) made
// ingest count input_unexpected = 1: the input loop's first state(true) wrote an input state that
// ingest never asked for (stream/ingest input.go onInputState refuses it when the session has no
// input). A session whose rights name no input says nothing about input; one with input still does.

type writeRec struct {
	mu    sync.Mutex
	types []byte
}

func (w *writeRec) wr(typ byte, p []byte) error {
	w.mu.Lock()
	w.types = append(w.types, typ)
	w.mu.Unlock()
	return nil
}

func (w *writeRec) got() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.types...)
}

func loopFor(t *testing.T, rights grant.Rights, key []byte, feed func(x *sess)) []byte {
	t.Helper()
	var sid [16]byte
	rand.Read(sid[:])
	inj := &recInj{}
	ctx, cancel := context.WithCancelCause(context.Background())
	rec := &writeRec{}
	x := &sess{a: &Agent{cfg: Config{NewInjector: func() (input.Injector, error) { return inj, nil }}},
		ctx: ctx, cancel: cancel, start: pcctl.Start{Session: sid}, key: key,
		gs:      &grantState{rights: rights, expiry: time.Now().Add(time.Hour), skew: time.Minute},
		inputCh: make(chan []byte, 256), releaseCh: make(chan struct{}, 1), wr: rec.wr}
	done := make(chan struct{})
	go x.inputLoop(320, 180, done)
	if feed != nil {
		feed(x)
	}
	time.Sleep(1200 * time.Millisecond) // past the loop's 1 s tick and several 20 ms flushes
	x.cancel(errors.New("stopped by the server"))
	<-done
	return rec.got()
}

func TestAViewOnlySessionSaysNothingAboutInput(t *testing.T) {
	// a forged message reaches the loop too (ingest would never forward one): refused, and still
	// no ack goes out for it
	got := loopFor(t, grant.View, nil, func(x *sess) {
		var sid [16]byte
		k := make([]byte, 32)
		s := input.NewSealer(sid, k)
		_, m := s.Seal(input.Event{Kind: input.KindKey, Flags: input.FlagDown, Scan: input.Codes["KeyA"].Scan})
		x.inputCh <- append([]byte{input.ChanIn}, m[1:]...)
		x.releaseCh <- struct{}{}
	})
	if len(got) != 0 {
		t.Fatalf("a view-only session wrote %d input messages (types %q): ingest counts each as input_unexpected", len(got), got)
	}
}

func TestASessionWithInputStillSaysItsState(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	got := loopFor(t, grant.View|grant.Input, key, nil)
	if len(got) == 0 || got[0] != pcctl.TypeInputState {
		t.Fatalf("a session with the input right must say its input state first; wrote %q", got)
	}
}
