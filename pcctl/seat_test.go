// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import (
	"bytes"
	"testing"
)

func TestSeatWrapsAMessage(t *testing.T) {
	b := Seat(258, TypeInput, []byte("abc"))
	if !bytes.Equal(b, []byte{1, 2, 'I', 'a', 'b', 'c'}) {
		t.Fatalf("% x", b)
	}
	n, inner, p, ok := ParseSeat(b)
	if !ok || n != 258 || inner != TypeInput || string(p) != "abc" {
		t.Fatal(n, inner, p, ok)
	}
	if _, inner, p, ok = ParseSeat(Seat(1, SeatLetGo, nil)); !ok || inner != 'L' || len(p) != 0 {
		t.Fatal("an empty inner payload")
	}
	for i := 0; i < seatHead; i++ {
		if _, _, _, ok := ParseSeat(b[:i]); ok {
			t.Fatalf("%d bytes are a message", i)
		}
	}
	if !known[TypeSeat] || knownFiles[TypeSeat] {
		t.Fatal("the control connection has the type, a files connection does not")
	}
}

// What somebody alone, and an older server, may see of all this: one field of the hello.
func TestSeatsInTheHelloAndTheState(t *testing.T) {
	h := Hello{Codec: "VP8", Outputs: 1}
	old := string(h.Marshal())
	h.Seats = MaxSeats
	if got, want := string(h.Marshal()), old[:len(old)-1]+`,"seats":5}`; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	s := InputState{Desktop: "Default", Out: "x"}
	was := string(s.Marshal())
	s.Held = true
	if got, want := string(s.Marshal()), was[:len(was)-1]+`,"held":true}`; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
}
