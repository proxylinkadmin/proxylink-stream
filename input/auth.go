// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	Version     = 1
	TagIngest   = 8
	TagPC       = 16
	HeaderLen   = 1 + 8
	ingestLabel = "proxylink input ingest key v1"
	macLabel    = "PLIN1"
	// MaxMessage: the largest browser message (a clipboard put).
	MaxMessage = HeaderLen + 3 + 2*MaxClipUnits + TagIngest + TagPC
)

var (
	ErrShape = errors.New("input: message shape")
	ErrMAC   = errors.New("input: MAC does not verify")
	ErrOrder = errors.New("input: sequence number not newer than the last one accepted")
)

// IngestKey: the key ingest gets. HMAC is one-way: ingest cannot get the
// input key back from it, so it cannot make the PC's tag.
func IngestKey(inputKey []byte) []byte {
	m := hmac.New(sha256.New, inputKey)
	m.Write([]byte(ingestLabel))
	return m.Sum(nil)
}

func mac(key []byte, session [16]byte, ch byte, seq uint64, body []byte, n int) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(macLabel))
	m.Write(session[:])
	var h [9]byte
	h[0] = ch
	binary.BigEndian.PutUint64(h[1:], seq)
	m.Write(h[:])
	m.Write(body)
	return m.Sum(nil)[:n]
}

// Sealer is the browser's side (the page does the same in JavaScript; this
// Go copy is the tests' and the Go test viewer's).
type Sealer struct {
	session      [16]byte
	key, ingest  []byte
	seqIn, seqMv uint64
}

func NewSealer(session [16]byte, inputKey []byte) *Sealer {
	return &Sealer{session: session, key: inputKey, ingest: IngestKey(inputKey)}
}

// Seal returns the channel and the message for one event.
func (s *Sealer) Seal(e Event) (byte, []byte) {
	body := Encode(e)
	if body == nil {
		return 0, nil
	}
	ch := Channel(e.Kind)
	var seq uint64
	if ch == ChanIn {
		s.seqIn++
		seq = s.seqIn
	} else {
		s.seqMv++
		seq = s.seqMv
	}
	return ch, SealRaw(s.session, s.key, s.ingest, ch, seq, body)
}

// SealRaw: a message with any sequence number and body (tests forge with it).
func SealRaw(session [16]byte, key, ingestKey []byte, ch byte, seq uint64, body []byte) []byte {
	out := make([]byte, 0, HeaderLen+len(body)+TagIngest+TagPC)
	out = append(out, Version)
	out = binary.BigEndian.AppendUint64(out, seq)
	out = append(out, body...)
	out = append(out, mac(ingestKey, session, ch, seq, body, TagIngest)...)
	return append(out, mac(key, session, ch, seq, body, TagPC)...)
}

// Window is one channel's sequence rule, kept by ingest and by the PC.
type Window struct{ last uint64 }

// Accept: on 'i' strictly larger than the last; on 'm' the same (a move older
// than the newest one seen is worth nothing).
func (w *Window) Take(seq uint64) bool {
	if seq == 0 || seq <= w.last {
		return false
	}
	w.last = seq
	return true
}

// Checked is what survived a MAC check: the parts, not yet decoded.
type Checked struct {
	Ch    byte
	Seq   uint64
	Body  []byte
	TagPC []byte
}

// Forward: the bytes ingest sends the PC (channel | seq | body | tagPC).
func (c Checked) Forward() []byte {
	out := make([]byte, 0, 1+8+len(c.Body)+TagPC)
	out = append(out, c.Ch)
	out = binary.BigEndian.AppendUint64(out, c.Seq)
	out = append(out, c.Body...)
	return append(out, c.TagPC...)
}

// CheckIngest: ingest's check of a browser message on channel ch. It does
// not look at the sequence rule (the caller's Window) or decode the body.
func CheckIngest(ingestKey []byte, session [16]byte, ch byte, msg []byte) (Checked, error) {
	if (ch != ChanIn && ch != ChanMove) || len(msg) < HeaderLen+1+TagIngest+TagPC || len(msg) > MaxMessage || msg[0] != Version {
		return Checked{}, ErrShape
	}
	seq := binary.BigEndian.Uint64(msg[1:9])
	body := msg[HeaderLen : len(msg)-TagIngest-TagPC]
	ti := msg[len(msg)-TagIngest-TagPC : len(msg)-TagPC]
	if !hmac.Equal(ti, mac(ingestKey, session, ch, seq, body, TagIngest)) {
		return Checked{}, ErrMAC
	}
	return Checked{Ch: ch, Seq: seq, Body: body, TagPC: msg[len(msg)-TagPC:]}, nil
}

// CheckPC: the PC's check of what ingest forwarded. The MAC under the input
// key is the ONLY thing that makes a message the browser's: whatever ingest
// or the edge did, a message without it is refused.
func CheckPC(inputKey []byte, session [16]byte, fwd []byte) (Checked, error) {
	c, err := Split(fwd)
	if err != nil {
		return Checked{}, err
	}
	if !hmac.Equal(c.TagPC, mac(inputKey, session, c.Ch, c.Seq, c.Body, TagPC)) {
		return Checked{}, ErrMAC
	}
	return c, nil
}

// Split: the parts of a forwarded message, NOT checked. Good for its place in a queue and for refusing it,
// never for applying it.
func Split(fwd []byte) (Checked, error) {
	if len(fwd) < 1+8+1+TagPC || len(fwd) > MaxMessage {
		return Checked{}, ErrShape
	}
	if fwd[0] != ChanIn && fwd[0] != ChanMove {
		return Checked{}, ErrShape
	}
	return Checked{Ch: fwd[0], Seq: binary.BigEndian.Uint64(fwd[1:9]), Body: fwd[9 : len(fwd)-TagPC], TagPC: fwd[len(fwd)-TagPC:]}, nil
}
