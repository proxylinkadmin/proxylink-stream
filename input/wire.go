// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package input is the input path's shared core: the message grammar, the
// two MACs, the scan-code list, the caps, held keys and coordinates. It holds
// no Windows call: the one package that injects is package inject, built only
// with the build tag "input".
//
// One message, as the browser sends it on a data channel:
//
//	ver(1)=1 | seq(8) | body | tagIngest(8) | tagPC(16)
//
// body is one kind byte and fixed fields (no JSON on the input path).
// The MACs are HMAC-SHA256 over
//
//	"PLIN1" | session(16) | channel(1) | seq(8) | body
//
// tagPC under the session's input key (only the browser and the PC hold it:
// the grant carries it sealed to the PC), tagIngest under IngestKey(input
// key), which the ProxyLink server gives ingest. Ingest checks tagIngest, strips it and
// forwards channel | seq | body | tagPC; the PC checks tagPC. So the edge can
// make neither tag, and ingest cannot make the PC's (made end to
// end on purpose: the PC checks it).
//
// Channels: 'i' ("in": ordered, reliable) carries every kind but moves; 'm'
// ("move": unordered, no retransmit) carries only moves. Each channel has its
// own sequence space: on 'i' a sequence number must be larger than the last
// one accepted, on 'm' a move older than the newest one accepted is dropped.
package input

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

const (
	ChanIn   = 'i'
	ChanMove = 'm'

	KindKey       = 'k' // a physical key by scan code
	KindText      = 't' // UTF-16 code units, typed as Unicode
	KindMove      = 'm' // pointer to (x, y) in picture pixels
	KindButton    = 'b' // a mouse button at (x, y)
	KindWheel     = 'w' // wheel steps at (x, y)
	KindRelease   = 'r' // release every key and button
	KindSAS       = 's' // Ctrl+Alt+Del (way (a): the PC's policy decides)
	KindClipPut   = 'p' // the technician's text to the PC's clipboard
	KindClipGet   = 'g' // ask for the PC's clipboard text; optionally only if it changed after a copy key
	KindClipFiles = 'f' // put a paste that was uploaded whole on the PC's clipboard: its files, its picture or its long text
	KindOutput    = 'o' // show another of the PC's screens (its id, 1..MaxOutputID)
	KindLock      = 'l' // lock the PC (LockWorkStation; Windows takes Win+L from no program). Never a guest's

	// What a KindClipFiles is of (package xfer has the same numbers), and the highest number of a paste.
	PasteFiles   = 1
	PastePicture = 2
	PasteText    = 3
	MaxPaste     = 999_999_999

	MaxTextUnits = 256
	// MaxClipUnits: 12,000 UTF-16 code units (24,000 bytes) so a clipboard
	// message fits one control frame (pcctl.MaxFrame, 32 KiB) whole. The
	// clipboard limit of 64 KiB needs chunking: not in this version.
	MaxClipUnits = 12000
	// MaxOutputID: the highest id a screen can have (package screens, MaxOutputs).
	MaxOutputID = 16

	FlagDown     = 1
	FlagExtended = 2
	FlagRepeat   = 4

	BtnLeft, BtnRight, BtnMiddle, BtnX1, BtnX2 = 1, 2, 3, 4, 5
)

var ErrBody = errors.New("input: message body not understood")

// Event is one decoded body. Only the fields of its kind are set.
type Event struct {
	Kind   byte
	Flags  byte   // key
	Scan   uint16 // key
	Units  []uint16
	Gen    uint16 // move, button, wheel
	X, Y   uint16
	Button byte
	Down   bool // key, button
	DY, DX int16
	// CopyKey (clipboard get): 0, or the sequence number on "in" of the technician's own C or X
	// key-down (his Ctrl+C or Ctrl+X). With it the PC answers with the text ONLY when its clipboard
	// changed after it applied that key-down, and says which (ClipText, label PLCB2); otherwise it
	// answers with no text, so the PC's older clipboard never leaves it on that path.
	CopyKey uint64
	// Output (KindOutput): the id of the screen to show, as the PC's own list names it.
	Output byte
	// KindClipFiles: what, which paste of this session, and how many the page saw arrive.
	What         byte
	Paste, Count uint32
}

// goodPaste: a picture and a text are one.
func (e Event) goodPaste() bool {
	return e.What >= PasteFiles && e.What <= PasteText && e.Paste >= 1 && e.Paste <= MaxPaste && e.Count >= 1 && (e.What == PasteFiles || e.Count == 1)
}

func (e Event) KeyDown() bool  { return e.Flags&FlagDown != 0 }
func (e Event) Extended() bool { return e.Flags&FlagExtended != 0 }

// Text: the units as a Go string (for the key log).
func (e Event) Text() string { return string(utf16.Decode(e.Units)) }

// Channel: the one channel a kind may arrive on.
func Channel(kind byte) byte {
	if kind == KindMove {
		return ChanMove
	}
	return ChanIn
}

// Encode a body. The caller made e; a bad e is a programming error and
// returns nil.
func Encode(e Event) []byte {
	b := []byte{e.Kind}
	switch e.Kind {
	case KindKey:
		b = append(b, e.Flags)
		b = binary.BigEndian.AppendUint16(b, e.Scan)
	case KindText, KindClipPut:
		max := MaxTextUnits
		if e.Kind == KindClipPut {
			max = MaxClipUnits
		}
		if len(e.Units) == 0 || len(e.Units) > max {
			return nil
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.Units)))
		for _, u := range e.Units {
			b = binary.BigEndian.AppendUint16(b, u)
		}
	case KindMove, KindButton, KindWheel:
		b = binary.BigEndian.AppendUint16(b, e.Gen)
		b = binary.BigEndian.AppendUint16(b, e.X)
		b = binary.BigEndian.AppendUint16(b, e.Y)
		switch e.Kind {
		case KindButton:
			d := byte(0)
			if e.Down {
				d = 1
			}
			b = append(b, e.Button, d)
		case KindWheel:
			b = binary.BigEndian.AppendUint16(b, uint16(e.DY))
			b = binary.BigEndian.AppendUint16(b, uint16(e.DX))
		}
	case KindClipGet:
		if e.CopyKey != 0 {
			b = binary.BigEndian.AppendUint64(b, e.CopyKey)
		}
	case KindOutput:
		if e.Output < 1 || e.Output > MaxOutputID {
			return nil
		}
		b = append(b, e.Output)
	case KindClipFiles:
		if !e.goodPaste() {
			return nil
		}
		b = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(append(b, e.What), e.Paste), e.Count)
	case KindRelease, KindSAS, KindLock:
	default:
		return nil
	}
	return b
}

// Decode a body: the length must be exactly the kind's, every field in range.
// It never allocates more than the body's own length.
func Decode(b []byte) (Event, error) {
	var e Event
	if len(b) == 0 {
		return e, ErrBody
	}
	e.Kind = b[0]
	p := b[1:]
	u16 := func(i int) uint16 { return binary.BigEndian.Uint16(p[i:]) }
	switch e.Kind {
	case KindKey:
		if len(p) != 3 || p[0]&^(FlagDown|FlagExtended|FlagRepeat) != 0 {
			return e, ErrBody
		}
		e.Flags, e.Scan = p[0], u16(1)
		e.Down = e.KeyDown()
		if e.Flags&FlagRepeat != 0 && !e.Down {
			return e, ErrBody // a repeat is a down
		}
	case KindText, KindClipPut:
		max := MaxTextUnits
		if e.Kind == KindClipPut {
			max = MaxClipUnits
		}
		if len(p) < 2 {
			return e, ErrBody
		}
		n := int(u16(0))
		if n == 0 || n > max || len(p) != 2+2*n {
			return e, ErrBody
		}
		e.Units = make([]uint16, n)
		for i := range e.Units {
			u := u16(2 + 2*i)
			if u < 0x20 && u != '\t' && u != '\n' && u != '\r' {
				return e, ErrBody // no control character but tab and line ends
			}
			e.Units[i] = u
		}
	case KindMove:
		if len(p) != 6 {
			return e, ErrBody
		}
		e.Gen, e.X, e.Y = u16(0), u16(2), u16(4)
	case KindButton:
		if len(p) != 8 || p[6] < BtnLeft || p[6] > BtnX2 || p[7] > 1 {
			return e, ErrBody
		}
		e.Gen, e.X, e.Y, e.Button, e.Down = u16(0), u16(2), u16(4), p[6], p[7] == 1
	case KindWheel:
		if len(p) != 10 {
			return e, ErrBody
		}
		e.Gen, e.X, e.Y = u16(0), u16(2), u16(4)
		e.DY, e.DX = int16(u16(6)), int16(u16(8))
		const most = 120 * 30 // 30 notches in one message
		if e.DY > most || e.DY < -most || e.DX > most || e.DX < -most || (e.DY == 0 && e.DX == 0) {
			return e, ErrBody
		}
	case KindClipGet:
		switch len(p) {
		case 0:
		case 8:
			if e.CopyKey = binary.BigEndian.Uint64(p); e.CopyKey == 0 {
				return e, ErrBody // "no copy key" is the empty body, never a zero
			}
		default:
			return e, ErrBody
		}
	case KindOutput:
		if len(p) != 1 || p[0] < 1 || p[0] > MaxOutputID {
			return e, ErrBody
		}
		e.Output = p[0]
	case KindClipFiles:
		if len(p) != 9 {
			return e, ErrBody
		}
		e.What, e.Paste, e.Count = p[0], binary.BigEndian.Uint32(p[1:]), binary.BigEndian.Uint32(p[5:])
		if !e.goodPaste() {
			return e, ErrBody
		}
	case KindRelease, KindSAS, KindLock:
		if len(p) != 0 {
			return e, ErrBody
		}
	default:
		return e, ErrBody
	}
	return e, nil
}
