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
)

var reasonWords = map[byte]string{ReasonDesktopChange: "desktop_change", ReasonHeld30s: "held_30s",
	ReasonGrantExpired: "grant_expired", ReasonNarrowed: "narrowed", ReasonServerRelease: "server_release", ReasonStopped: "stopped"}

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
//	seq(8) | units (UTF-16 BE) | tag(16)
//
// tag = HMAC-SHA256(input key, "PLCB1" | session(16) | seq(8) | units)[:16].
// The text goes onto the TECHNICIAN's clipboard and into their
// own terminal, so the page shows it only when the tag checks: ingest and the
// edge hold no input key and cannot make one (pastejacking).
const clipLabel = "PLCB1"

func clipTag(key []byte, session [16]byte, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(clipLabel))
	m.Write(session[:])
	m.Write(body)
	return m.Sum(nil)[:TagPC]
}

func AppendClipText(key []byte, session [16]byte, seq uint64, units []uint16) []byte {
	b := binary.BigEndian.AppendUint64(nil, seq)
	for _, u := range units {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return append(b, clipTag(key, session, b)...)
}

// ParseClipText: ingest's reading (the shape only; it cannot check the tag).
func ParseClipText(b []byte) (seq uint64, units []uint16, tag []byte, ok bool) {
	if len(b) < 8+TagPC || (len(b)-8-TagPC)%2 != 0 || (len(b)-8-TagPC)/2 > MaxClipUnits {
		return 0, nil, nil, false
	}
	body := b[:len(b)-TagPC]
	u := make([]uint16, (len(body)-8)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(body[8+2*i:])
	}
	return binary.BigEndian.Uint64(b), u, b[len(b)-TagPC:], true
}

// CheckClipText: the page's check (the page does it in JavaScript; this Go
// copy is the tests').
func CheckClipText(key []byte, session [16]byte, seq uint64, units []uint16, tag []byte) bool {
	b := binary.BigEndian.AppendUint64(nil, seq)
	for _, u := range units {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return len(tag) == TagPC && hmac.Equal(tag, clipTag(key, session, b))
}
