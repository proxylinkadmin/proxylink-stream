// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import "encoding/binary"

// Several people on one picture. The first person of a picture speaks as
// everybody did before there were seats: untagged. Whoever joins has a number
// from 1 up, given by the server, rising by one and never used twice on one
// connection. Every message for or from them is one of today's messages inside a
// TypeSeat:
//
//	seat (2 bytes, big-endian) | inner type (1 byte) | the inner payload
//
// An inner type nobody knows, or a seat that does not exist, is dropped and
// counted; the connection and the other seats go on.

// MaxSeats: people on one picture, the first one included (Hello.Seats).
const MaxSeats = 5

// Inner types that exist only inside a TypeSeat; the others are today's.
const (
	SeatLetGo = 'L' // relay -> PC: empty: let go of what this seat holds; it goes on
	SeatFiles = 'F' // relay -> PC: one byte: 1 = open the files connection for this seat, 0 = close it
)

const seatHead = 3

// Seat wraps one message.
func Seat(n uint16, inner byte, p []byte) []byte {
	b := make([]byte, 0, seatHead+len(p))
	b = binary.BigEndian.AppendUint16(b, n)
	return append(append(b, inner), p...)
}

// ParseSeat: ok = false when it is too short to name a seat and a type.
func ParseSeat(b []byte) (n uint16, inner byte, p []byte, ok bool) {
	if len(b) < seatHead {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(b), b[2], b[seatHead:], true
}
