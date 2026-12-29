// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"testing"
	"time"
)

// unlimited: a message as the server passes it on, without the server's own caps.
func unlimited(t *testing.T, w *world, e Event) []byte {
	t.Helper()
	ch, msg := w.s.Seal(e)
	c, err := CheckIngest(IngestKey(w.key), w.sess, ch, msg)
	if err != nil {
		t.Fatal(err)
	}
	return c.Forward()
}

// The caps count by the time a message came; the grant's end by the time of its turn.
func TestTheCapsCountByWhenAMessageCame(t *testing.T) {
	t0 := time.Now()
	end := t0.Add(5 * time.Second)
	w := newWorld(t, RightInput)
	w.exp = end
	turn := t0.Add(4 * time.Second)
	at := func(e Event, now, came time.Time) Result {
		_, _, res, _ := w.app.ApplyCame(unlimited(t, w, e), now, came)
		return res
	}
	for i := 0; i < 80; i++ {
		e := Event{Kind: KindKey, Scan: 0x1E, Down: i%2 == 0}
		if e.Down {
			e.Flags = FlagDown
		}
		if r := at(e, turn, t0.Add(time.Duration(i)*50*time.Millisecond)); r != Applied {
			t.Fatalf("key %d: %v", i, r)
		}
	}
	if r := at(Event{Kind: KindKey, Scan: 0x1E, Flags: FlagDown, Down: true}, end.Add(time.Second), t0.Add(4*time.Second)); r != Expired {
		t.Errorf("it came before the grant's end and its turn is after it: %v", r)
	}
}

// The up of what is held passes a spent cap; the up of what is not held does not.
func TestTheUpOfWhatIsHeldPassesASpentCap(t *testing.T) {
	now := time.Now()
	w := newWorld(t, RightInput)
	send := func(e Event) Result {
		if e.Down && e.Kind == KindKey {
			e.Flags = FlagDown
		}
		_, _, res, _ := w.app.ApplyCame(unlimited(t, w, e), now, now)
		return res
	}
	for _, c := range []struct{ down, other Event }{
		{Event{Kind: KindKey, Scan: 0x2A, Down: true}, Event{Kind: KindKey, Scan: 0x1E}},
		{Event{Kind: KindButton, Gen: 1, X: 1, Y: 1, Button: BtnLeft, Down: true}, Event{Kind: KindButton, Gen: 1, X: 1, Y: 1, Button: BtnRight}},
	} {
		if r := send(c.down); r != Applied {
			t.Fatal(r)
		}
		n := 0
		for ; send(c.other) == Applied; n++ {
			if n > 1000 {
				t.Fatal("the cap is never spent")
			}
		}
		up := c.down
		up.Down = false
		if r := send(c.other); r != RateCapped {
			t.Errorf("the up of what is not held: %v", r)
		}
		if r := send(up); r != Applied || w.app.Held() != 0 {
			t.Errorf("the up of what is held: %v, %d still down", r, w.app.Held())
		}
	}
}

// slowInj: an injector that waits before a key (Waiter).
type slowInj struct {
	*rec
	wait time.Duration
}

func (s slowInj) Key(scan uint16, ext, down bool) error {
	time.Sleep(s.wait)
	return s.rec.Key(scan, ext, down)
}

// A key that waited in the injector is held since it went down: the wait is not a part of HoldLimit.
func TestAKeyIsHeldSinceItWentDown(t *testing.T) {
	w := newWorld(t, RightInput)
	const wait = 300 * time.Millisecond
	w.app.inj = slowInj{w.inj, wait}
	turn := time.Now()
	if _, _, r, _ := w.app.Apply(unlimited(t, w, Event{Kind: KindKey, Scan: 0x1D, Flags: FlagDown, Down: true}), turn); r != Applied {
		t.Fatal(r)
	}
	if w.app.Tick(turn.Add(HoldLimit + wait/2)); w.app.Held() != 1 {
		t.Error("let go before it was down for HoldLimit")
	}
	if w.app.Tick(turn.Add(HoldLimit + 2*wait)); w.app.Held() != 0 {
		t.Error("still down after HoldLimit")
	}
}
