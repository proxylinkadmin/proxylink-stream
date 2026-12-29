// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// movesFocus: while a text goes in, the keyboard moves into a password box.
type movesFocus struct {
	*tapeInj
	f *focus
}

func (m movesFocus) Text(u []uint16) error { m.f.set(keyfield.Secret); return m.tapeInj.Text(u) }

// A text is logged by the stricter of the field before it went in and the field after, also when it waited for
// somebody else's Shift first.
func TestSeatsATextIsLookedAtBeforeAndAfter(t *testing.T) {
	for _, waits := range []bool{false, true} {
		f := &focus{is: keyfield.Clear}
		r := newCrowdNow(t, func(c *streamer.Config) {
			open := c.NewInjector
			c.NewInjector = func() (input.Injector, error) { i, err := open(); return movesFocus{i.(*tapeInj), f}, err }
			c.KeyField = f
		})
		a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
		if waits {
			a.must(input.Applied, key(scShift, true))
		}
		n := b.send(input.Event{Kind: input.KindText, Units: []uint16{'b'}})
		if waits {
			time.Sleep(60 * time.Millisecond)
			a.send(key(scShift, false))
		}
		b.has("the answer", func() bool { _, ok := b.acks[n]; return ok })
		r.l.mu.Lock()
		got, field := keyfield.Split(b.acks[n])
		r.l.mu.Unlock()
		if got.Result != input.Applied || field != keyfield.Secret {
			t.Errorf("waits %v: %s, %s", waits, got.Result, field)
		}
	}
}
