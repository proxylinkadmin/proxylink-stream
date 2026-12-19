// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pcstatus is the PC's word about its own streamer on the control connection
// (read by the server's health check): "my worker is READY" (Desktop Duplication and the
// encoder initialised, one frame captured and encoded and discarded), the restart policy's count of quick ends in
// a row, and the PC's own healthy mark.
//
// It rides as the PAYLOAD of pcctl's keep-alive ('K'), PC -> relay only. pcctl's three pinned files
// do not change: Write takes a payload for every known type, and an ingest from before this word
// reads a keep-alive and ignores what it carries. An EMPTY keep-alive (every streamer built before
// this word, and any keep-alive the PC sends without it) says nothing, and a PC that said nothing
// is NEVER ready: the server offers it nothing (unknown is never healthy).
//
//	byte 0   flags: bit 0 = ready; every other bit 0 (a set bit is a protocol error)
//	byte 1   the restart policy's quick ends in a row, 0..255 (255 = that many or more)
//	byte 2,3 the PC's HEALTHY_SECONDS, big endian, 1..3600
//
// Exactly Len bytes, or the connection ends (a closed shape, checked before anything is kept).
// The newest word on a connection wins; a word never outlives its connection. What the PC says
// here only ever makes the server say NO more often than the server's own clock would: the age of
// the control connection is the server's, never the PC's.
//
// What the streamer must keep:
//   - send the word when it CHANGES and with ordinary keep-alives, never in a loop: ingest ends a
//     connection that changes its word more than 6 times in a minute (ingest.WordChangesPerMinute);
//   - a worker that restarts under a living control connection says not-ready first and ready again
//     when it is: ingest then counts the healthy time from that newest `ready`, not from the
//     connection's start. The cleaner way is still "a new worker = a new control connection".
//
// The PC's streamer (its own repository) carries the SAME file: the two sides must speak the
// same bytes. Until a streamer sends this word, no PC is ready.
package pcstatus

import "encoding/binary"

const (
	Len        = 4
	flagReady  = 0x01
	MaxHealthy = 3600
)

type Word struct {
	Ready     bool
	QuickEnds uint8
	Healthy   uint16 // seconds
}

func (w Word) Marshal() []byte {
	b := make([]byte, Len)
	if w.Ready {
		b[0] = flagReady
	}
	b[1] = w.QuickEnds
	binary.BigEndian.PutUint16(b[2:], w.Healthy)
	return b
}

// Parse: the word, or false for anything that is not exactly one.
func Parse(b []byte) (Word, bool) {
	if len(b) != Len || b[0]&^flagReady != 0 {
		return Word{}, false
	}
	w := Word{Ready: b[0]&flagReady != 0, QuickEnds: b[1], Healthy: binary.BigEndian.Uint16(b[2:])}
	if w.Healthy < 1 || w.Healthy > MaxHealthy {
		return Word{}, false
	}
	return w, true
}
