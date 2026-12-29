// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"bytes"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The control reader looks at a person's release with their key while their end clears it: one after the other.
// (The race detector does not see what clear writes, so the lock itself is tried.)
func TestSeatsTheKeyIsNotReadWhileItIsCleared(t *testing.T) {
	was := bytes.Repeat([]byte{7}, 32)
	s := &seat{x: &sess{}, key: bytes.Clone(was), inputCh: make(chan queued, queueAll), lateCh: make(chan queued, 1)}
	ch, msg := input.NewSealer(s.session, was).Seal(input.Event{Kind: input.KindRelease})
	c, err := input.CheckIngest(input.IngestKey(was), s.session, ch, msg)
	if err != nil {
		t.Fatal(err)
	}
	m := c.Forward()
	waits := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		s.keyMu.Lock()
		go func() { f(); close(done) }()
		select {
		case <-done:
			t.Errorf("%s does not wait for the other", what)
		case <-time.After(50 * time.Millisecond):
		}
		if !bytes.Equal(s.key, was) {
			t.Errorf("%s: cleared under the reader's hands", what)
		}
		s.keyMu.Unlock()
		<-done
	}
	waits("the reader", func() { s.takeInput(m, true) })
	if s.pageLetGo.Load() == 0 {
		t.Fatal("the release is not known as one")
	}
	waits("the end", s.forgetKey)
	if !bytes.Equal(s.key, make([]byte, 32)) || s.isRelease(m) {
		t.Fatal("the key is still there")
	}
}
