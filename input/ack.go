// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// Ack: the PC's answer for one message on 'i' (PC -> ingest, batched).
//
// Ch AckPCRelease is not an answer: it says the PC let go of keys by itself.
// Then Seq is 0, Result holds the reason (Reason*), and for
// ReasonHeld30s N is the one key's scan code and Lang 1 when it is extended.
type Ack struct {
	Ch     byte
	Seq    uint64
	Result Result
	Lang   uint16 // the PC's layout when it applied (keys, text)
	N      uint16 // clipboard from the PC: units returned; InjectFailed: events inserted
	Of     uint16 // InjectFailed after a short insert: events in the call
}

const AckLen = 1 + 8 + 1 + 2 + 2 + 2

// AckPCRelease: the channel byte of a release the PC made by itself.
const AckPCRelease = 'r'

// Why the PC let go by itself.
const (
	ReasonDesktopChange = 1 // the input desktop changed (lock, sign-in, UAC)
	ReasonHeld30s       = 2 // one key held HoldLimit with no repeat
	ReasonGrantExpired  = 3
	ReasonNarrowed      = 4 // reserved: no longer sent (a renew with other rights ends the session)
	ReasonServerRelease = 5 // ingest's release (the session is ending, or the page's heartbeat lapsed)
	ReasonStopped       = 6 // the session stopped
	ReasonScreenSize    = 7 // the screen changed size: held mouse buttons are let go
	ReasonOtherPerson   = 8 // somebody else is on the PC and works: what this person held is let go (seats.go, rules 7 and 13)
)

var reasonWords = map[byte]string{ReasonDesktopChange: "desktop_change", ReasonHeld30s: "held_30s",
	ReasonGrantExpired: "grant_expired", ReasonNarrowed: "narrowed", ReasonServerRelease: "server_release", ReasonStopped: "stopped",
	ReasonScreenSize: "screen_size", ReasonOtherPerson: "other_person"}

// ReasonWord: the key log's word for a release reason.
func ReasonWord(r byte) string {
	if w, ok := reasonWords[r]; ok {
		return w
	}
	return "unknown"
}

// ReleaseAck: the acknowledgement of a release the PC made by itself; k is
// the one key for ReasonHeld30s, nil for everything.
func ReleaseAck(reason byte, k *Key) Ack {
	a := Ack{Ch: AckPCRelease, Result: Result(reason)}
	if k != nil {
		a.N = k.Scan
		if k.Ext {
			a.Lang = 1
		}
	}
	return a
}

func AppendAck(b []byte, a Ack) []byte {
	b = append(b, a.Ch)
	b = binary.BigEndian.AppendUint64(b, a.Seq)
	b = append(b, byte(a.Result))
	b = binary.BigEndian.AppendUint16(b, a.Lang)
	b = binary.BigEndian.AppendUint16(b, a.N)
	return binary.BigEndian.AppendUint16(b, a.Of)
}

// ParseAcks: a batch; nil when the length is not a multiple of AckLen.
func ParseAcks(b []byte) []Ack {
	if len(b) == 0 || len(b)%AckLen != 0 {
		return nil
	}
	out := make([]Ack, 0, len(b)/AckLen)
	for ; len(b) > 0; b = b[AckLen:] {
		out = append(out, Ack{Ch: b[0], Seq: binary.BigEndian.Uint64(b[1:]), Result: Result(b[9]),
			Lang: binary.BigEndian.Uint16(b[10:]), N: binary.BigEndian.Uint16(b[12:]), Of: binary.BigEndian.Uint16(b[14:])})
	}
	return out
}

// ClipText: the PC's clipboard text for one 'g' (PC -> ingest -> page):
//
//	seq(8) | copyKey(8) | flags(1) | units (UTF-16 BE) | tag(16)
//
// tag = HMAC-SHA256(input key, "PLCB2" | session(16) | seq(8) | copyKey(8) | flags(1) | units)[:16]
// The text goes onto the TECHNICIAN's clipboard and into their
// own terminal, so the page shows it only when the tag checks: ingest and the
// edge hold no input key and cannot make one (pastejacking).
//
// copyKey is the get's own CopyKey (0 for a plain get). ClipChanged in flags
// is the PC's word that its clipboard sequence number changed after it applied
// that key-down: the technician's Ctrl+C really copied.
// Without ClipChanged, a get with a copy key carries NO units: the PC's older
// clipboard is not sent on that path at all. The label is not the first
// shape's "PLCB1", so a page that knows only that never takes this one.
const clipLabel = "PLCB2"

// ClipChanged: flags bit, the clipboard changed after the copy key went down.
const ClipChanged = 1

// ClipHeadLen: seq, copyKey and flags before the units.
const ClipHeadLen = 8 + 8 + 1

// ClipAnswer: one decoded ClipText.
type ClipAnswer struct {
	Seq, CopyKey uint64
	Flags        byte
	Units        []uint16
	Tag          []byte
}

func clipTag(key []byte, session [16]byte, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(clipLabel))
	m.Write(session[:])
	m.Write(body)
	return m.Sum(nil)[:TagPC]
}

func clipBody(seq, copyKey uint64, flags byte, units []uint16) []byte {
	b := binary.BigEndian.AppendUint64(nil, seq)
	b = binary.BigEndian.AppendUint64(b, copyKey)
	b = append(b, flags)
	for _, u := range units {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return b
}

func AppendClipText(key []byte, session [16]byte, seq, copyKey uint64, flags byte, units []uint16) []byte {
	b := clipBody(seq, copyKey, flags, units)
	return append(b, clipTag(key, session, b)...)
}

// ParseClipText: ingest's reading (the shape only; it cannot check the tag).
func ParseClipText(b []byte) (ClipAnswer, bool) {
	n := len(b) - ClipHeadLen - TagPC
	if n < 0 || n%2 != 0 || n/2 > MaxClipUnits || b[16]&^ClipChanged != 0 {
		return ClipAnswer{}, false
	}
	a := ClipAnswer{Seq: binary.BigEndian.Uint64(b), CopyKey: binary.BigEndian.Uint64(b[8:]), Flags: b[16],
		Units: make([]uint16, n/2), Tag: b[len(b)-TagPC:]}
	for i := range a.Units {
		a.Units[i] = binary.BigEndian.Uint16(b[ClipHeadLen+2*i:])
	}
	return a, true
}

// CheckClipText: the page's check (the page does it in JavaScript; this Go
// copy is the tests').
func CheckClipText(key []byte, session [16]byte, a ClipAnswer) bool {
	return len(a.Tag) == TagPC && hmac.Equal(a.Tag, clipTag(key, session, clipBody(a.Seq, a.CopyKey, a.Flags, a.Units)))
}
