// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The words between ingest and a PC that seats several people: ONE file, written and read by the server's tests
// and read here, byte for byte. A change of it is a change for both
// sides: copy the server's file again, never edit this one.
const seatWireFile = "testdata/seat-wire.json"

func TestTheSeatWireIsTheOneTheServerSpeaks(t *testing.T) {
	raw, err := os.ReadFile(seatWireFile)
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Type     string
		MaxSeats int `json:"max_seats"`
		Hello    string
		Held     string
		Words    []struct {
			Name, To, Inner, Payload, Message string
			Seat                              uint16
		}
		Dropped []string
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		t.Fatal(err)
	}
	if w.Type != string(rune(TypeSeat)) || w.MaxSeats != MaxSeats {
		t.Fatalf("type %q, %d seats", w.Type, w.MaxSeats)
	}
	hello := Hello{Codec: "VP8", W: 1920, H: 1080, SSRC: 7, Seats: MaxSeats}.Marshal()
	state := InputState{Desktop: "Default", Gen: 3, Held: true}.Marshal()
	if !strings.Contains(string(hello), w.Hello) || !strings.Contains(string(state), w.Held) {
		t.Fatalf("%s %s", hello, state)
	}
	id := bytes.Repeat([]byte{0xab}, 16)
	// What this PC makes of the same words, with its own types.
	type word struct {
		to    string
		n     uint16
		inner byte
		p     []byte
	}
	ours := map[string]word{
		"somebody joins":                        {"pc", 1, TypeStart, Start{Session: [16]byte(id)}.Marshal()},
		"the grant for them":                    {"pc", 1, TypeGrant, []byte("PLSG1\n")},
		"go":                                    {"pc", 1, TypeGo, nil},
		"a new grant is due":                    {"pc", 1, TypeRenew, nil},
		"input":                                 {"pc", 258, TypeInput, []byte{1, 2, 3}},
		"no more input, ever":                   {"pc", 1, TypeRelease, nil},
		"let go, and go on":                     {"pc", 1, SeatLetGo, nil},
		"files for this seat":                   {"pc", 1, SeatFiles, []byte{1}},
		"files no longer for the first one":     {"pc", 0, SeatFiles, []byte{0}},
		"this seat's end":                       {"pc", 1, TypeStop, []byte("viewer-gone")},
		"this seat's end, revoked":              {"pc", 1, TypeStop, StopPayload(true, "revoked")},
		"the first one's end while others stay": {"pc", 0, TypeStop, []byte("ended")},
		"nonce":                                 {"ingest", 1, TypeNonce, append(append([]byte{}, id...), make([]byte, 64)...)},
		"hello":                                 {"ingest", 1, TypeHello, hello},
		"refused":                               {"ingest", 6, TypeRefused, []byte("busy: every seat is taken")},
		"answers":                               {"ingest", 1, TypeAck, []byte{0}},
		"the state of input":                    {"ingest", 1, TypeInputState, state},
		"clipboard":                             {"ingest", 1, TypeClipText, []byte{9}},
		"the PC ended this seat":                {"ingest", 1, TypeStop, []byte("ended")},
	}
	if len(w.Words) != len(ours) {
		t.Errorf("%d words in the file, %d here", len(w.Words), len(ours))
	}
	for _, x := range w.Words {
		o, is := ours[x.Name]
		if !is {
			t.Errorf("%q: a word this PC does not know", x.Name)
			continue
		}
		delete(ours, x.Name)
		if x.To != o.to || x.Seat != o.n || x.Inner != string(rune(o.inner)) || x.Payload != hex.EncodeToString(o.p) {
			t.Errorf("%s: %+v, here %s %d %q %x", x.Name, x, o.to, o.n, o.inner, o.p)
		}
		m, err := hex.DecodeString(x.Message)
		if err != nil || !bytes.Equal(m, Seat(o.n, o.inner, o.p)) {
			t.Errorf("%s: %s, here %x", x.Name, x.Message, Seat(o.n, o.inner, o.p))
		}
		n, inner, p, ok := ParseSeat(m)
		if !ok || n != o.n || inner != o.inner || !bytes.Equal(p, o.p) {
			t.Errorf("%s: read as %d %q %x", x.Name, n, inner, p)
		}
	}
	for name := range ours {
		t.Errorf("%q is not in the file", name)
	}
	for _, x := range w.Dropped {
		m, _ := hex.DecodeString(x)
		if _, _, _, ok := ParseSeat(m); ok {
			t.Errorf("%q names a seat", x)
		}
	}
}
