// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package keyfield: where a key the PC applied went, as the PC says it in its acknowledgement
// (the rule: a key typed into a PASSWORD field is stored as a dot,
// never as the key).
//
// The PC marks the field in the two high bits of the ack's result byte (input.Ack.Result; every
// result word is below 0x40, so the bits are free and the ack stays 16 bytes):
//
//	0x40 Checked:  the PC looked at the focused element when it handled this message and got an answer
//	0x80 Password: that element is a password field (Windows UI Automation IsPassword, or an Edit
//	               control with ES_PASSWORD). Password alone counts as a password field.
//
// Neither bit: the PC did not look or could not tell (a streamer from before this rule, the secure
// desktop, UI Automation failing or too slow). Ingest then treats the key as one whose field is NOT
// KNOWN and stores no key code and no character for it: unknown is never "not a password".
//
// Package input is the PC's byte-for-byte copy of the server's package and does not know these bits; they
// live here until the next input protocol revision carries them into both copies. Ingest strips them
// before anything of package input reads the result.
package keyfield

import "github.com/proxylinkadmin/proxylink-stream/input"

const (
	Checked  byte = 0x40
	Password byte = 0x80
	Mask     byte = Checked | Password
)

// Field: what the PC said about the focused element.
type Field int

const (
	NotKnown Field = iota // no bit: the PC did not look, or could not tell
	Clear                 // Checked, not Password
	Secret                // Password (with or without Checked)
)

func (f Field) String() string {
	switch f {
	case Clear:
		return "clear"
	case Secret:
		return "password"
	}
	return "not_known"
}

// Stricter: the stricter of two fields, Secret > NotKnown > Clear. A key's up, repeat and the PC's
// own release of it are judged by this of their own field and the field of the key's DOWN (with
// key rollover the up of the last password character is handled after Enter or Tab moved the
// focus, and the PC then truthfully says "not a password field").
func Stricter(a, b Field) Field {
	rank := func(f Field) int {
		switch f {
		case Clear:
			return 0
		case Secret:
			return 2
		}
		return 1 // NotKnown, and anything else
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// Split: the field the ack names, and the ack with the two bits taken off (what package input and
// the page's notes may read).
func Split(a input.Ack) (input.Ack, Field) {
	b := byte(a.Result)
	f := NotKnown
	switch {
	case b&Password != 0:
		f = Secret
	case b&Checked != 0:
		f = Clear
	}
	a.Result = input.Result(b &^ Mask)
	return a, f
}

// Mark: the PC side (the rule the streamer follows): the result byte for field f.
func Mark(r input.Result, f Field) input.Result {
	switch f {
	case Clear:
		return input.Result(byte(r) | Checked)
	case Secret:
		return input.Result(byte(r) | Checked | Password)
	}
	return r
}
