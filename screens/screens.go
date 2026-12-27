// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package screens is the list of a PC's screens as the session carries it:
// numbers only (an id, a rectangle, two flags), which one is shown, why that
// changed, and the RTP timestamp from which the picture is of the shown one.
//
// It holds no Windows call and no network call. The PC's capture fills it,
// the PC's streamer sends it inside its input state, and the server and the
// page read it with the same checks (testdata/outputs.json is written by this
// package's own test and read by the other sides).
//
// No name ever leaves the PC: an id is a number the PC gives a screen while
// its process lives (Table), and means nothing after it.
package screens

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sort"
)

// MaxOutputs: more screens than this are not listed.
const MaxOutputs = 16

// MaxSide: the largest width or height of a screen (the picture's own limit).
const MaxSide = 16384

// Why the shown screen is the one it is.
const (
	WhyStart   = 0 // the session's first list
	WhyAsked   = 1 // the technician chose it
	WhyLost    = 2 // the screen that was shown went away, or the one asked for could not be shown
	WhyChanged = 3 // the list or a rectangle changed; the shown screen is the same one
	whyMax     = WhyChanged
)

const (
	flagMain   = 1
	flagCannot = 2
	flagsKnown = flagMain | flagCannot
)

// Output is one screen. X and Y are its place on the desktop in physical
// pixels (the main screen is at 0,0; a screen left of it has a negative X).
type Output struct {
	ID     uint8 // 1..MaxOutputs
	Main   bool
	Cannot bool // it cannot be shown (a rotated screen)
	X, Y   int32
	W, H   int32
}

// List is what one message says.
type List struct {
	Shown   uint8  // the id of the screen in the picture
	Why     uint8  // WhyStart ..
	FirstTS uint32 // RTP timestamp: every frame at or after it is of Shown
	Outputs []Output
}

const (
	version = 1
	headLen = 1 + 1 + 1 + 4
	outLen  = 1 + 1 + 2 + 2 + 2 + 2
	// MaxWire, MaxText: the longest list as bytes and as text.
	MaxWire = headLen + MaxOutputs*outLen
	MaxText = (MaxWire*4 + 2) / 3
)

var (
	ErrShape = errors.New("screens: not a list of this shape")
	ErrList  = errors.New("screens: a list that cannot be right")
)

// Check: the rules every side applies before it believes a list.
//
//	1..MaxOutputs screens; ids unique and 1..MaxOutputs; exactly one main
//	screen; the shown one is listed and can be shown; every side 2..MaxSide;
//	every place fits 16 bits; no two screens overlap; a known reason.
func Check(l List) error {
	n := len(l.Outputs)
	if n < 1 || n > MaxOutputs || l.Why > whyMax {
		return ErrList
	}
	var seen [MaxOutputs + 1]bool
	mains, shown := 0, false
	for i, o := range l.Outputs {
		if o.ID < 1 || o.ID > MaxOutputs || seen[o.ID] {
			return ErrList
		}
		seen[o.ID] = true
		if o.W < 2 || o.H < 2 || o.W > MaxSide || o.H > MaxSide {
			return ErrList
		}
		if o.X < -32768 || o.X > 32767 || o.Y < -32768 || o.Y > 32767 {
			return ErrList
		}
		if o.Main {
			mains++
		}
		if o.ID == l.Shown {
			if o.Cannot {
				return ErrList
			}
			shown = true
		}
		for _, p := range l.Outputs[:i] {
			if Overlap(o, p) {
				return ErrList
			}
		}
	}
	if mains != 1 || !shown {
		return ErrList
	}
	return nil
}

// Overlap: do the two rectangles share a pixel?
func Overlap(a, b Output) bool {
	return a.X < b.X+b.W && b.X < a.X+a.W && a.Y < b.Y+b.H && b.Y < a.Y+a.H
}

// Find the screen with this id.
func (l List) Find(id uint8) (Output, bool) {
	for _, o := range l.Outputs {
		if o.ID == id {
			return o, true
		}
	}
	return Output{}, false
}

// Fits: the shown screen is at least as large as the picture said to be of
// it (a picture is its screen with an odd last row or column dropped).
func (l List) Fits(picW, picH int) bool {
	o, ok := l.Find(l.Shown)
	return ok && picW > 0 && picH > 0 && int(o.W) >= picW && int(o.H) >= picH
}

// Marshal: the list as bytes, or nil when Check refuses it.
//
//	ver(1)=1 | shown(1) | why(1) | first_ts(4) | n x { id(1) flags(1) x(i16) y(i16) w(u16) h(u16) }
//
// All numbers big endian. A width or height of 16384 is sent as it is (it
// fits 16 bits).
func Marshal(l List) []byte {
	if Check(l) != nil {
		return nil
	}
	b := make([]byte, 0, headLen+len(l.Outputs)*outLen)
	b = append(b, version, l.Shown, l.Why)
	b = binary.BigEndian.AppendUint32(b, l.FirstTS)
	for _, o := range l.Outputs {
		f := byte(0)
		if o.Main {
			f |= flagMain
		}
		if o.Cannot {
			f |= flagCannot
		}
		b = append(b, o.ID, f)
		b = binary.BigEndian.AppendUint16(b, uint16(int16(o.X)))
		b = binary.BigEndian.AppendUint16(b, uint16(int16(o.Y)))
		b = binary.BigEndian.AppendUint16(b, uint16(o.W))
		b = binary.BigEndian.AppendUint16(b, uint16(o.H))
	}
	return b
}

// Parse: the exact length, a known version, known flag bits, then Check.
func Parse(b []byte) (List, error) {
	var l List
	if len(b) < headLen+outLen || len(b) > MaxWire || (len(b)-headLen)%outLen != 0 || b[0] != version {
		return l, ErrShape
	}
	l.Shown, l.Why = b[1], b[2]
	l.FirstTS = binary.BigEndian.Uint32(b[3:])
	p := b[headLen:]
	l.Outputs = make([]Output, 0, len(p)/outLen)
	for ; len(p) > 0; p = p[outLen:] {
		if p[1]&^flagsKnown != 0 {
			return List{}, ErrShape
		}
		l.Outputs = append(l.Outputs, Output{
			ID: p[0], Main: p[1]&flagMain != 0, Cannot: p[1]&flagCannot != 0,
			X: int32(int16(binary.BigEndian.Uint16(p[2:]))), Y: int32(int16(binary.BigEndian.Uint16(p[4:]))),
			W: int32(binary.BigEndian.Uint16(p[6:])), H: int32(binary.BigEndian.Uint16(p[8:])),
		})
	}
	if err := Check(l); err != nil {
		return List{}, err
	}
	return l, nil
}

var enc = base64.RawURLEncoding.Strict()

// Text: the list as one word of [A-Za-z0-9_-] (the input state is JSON), or
// "" when Check refuses it.
func Text(l List) string {
	b := Marshal(l)
	if b == nil {
		return ""
	}
	return enc.EncodeToString(b)
}

// ParseText: the inverse of Text, and nothing else: the word must be exactly
// what Text makes of the list it holds. Nothing longer than MaxText is
// decoded, and no byte outside [A-Za-z0-9_-] is taken (Go's decoder skips
// line breaks by itself; other decoders do not, and every reader of this
// word must give the same answer).
func ParseText(s string) (List, error) {
	if s == "" || len(s) > MaxText {
		return List{}, ErrShape
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return List{}, ErrShape
		}
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return List{}, ErrShape
	}
	l, err := Parse(b)
	if err != nil {
		return List{}, err
	}
	if Text(l) != s {
		return List{}, ErrShape
	}
	return l, nil
}

// Numbers: the number a person reads for each screen, by id. The main screen
// is always 1; the others follow from left to right, then from top to bottom.
// These are not the numbers Windows shows in its own settings.
func Numbers(outs []Output) map[uint8]int {
	rest := make([]Output, 0, len(outs))
	m := make(map[uint8]int, len(outs))
	for _, o := range outs {
		if o.Main {
			m[o.ID] = 1
		} else {
			rest = append(rest, o)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if rest[i].X != rest[j].X {
			return rest[i].X < rest[j].X
		}
		if rest[i].Y != rest[j].Y {
			return rest[i].Y < rest[j].Y
		}
		return rest[i].ID < rest[j].ID
	})
	for i, o := range rest {
		m[o.ID] = i + 2
	}
	return m
}

// AtOrAfter: is the RTP timestamp ts at or after first (serial numbers, 32
// bits)? The page opens the pointer for a new screen only on a frame for
// which this holds.
func AtOrAfter(ts, first uint32) bool { return ts-first < 1<<31 }
