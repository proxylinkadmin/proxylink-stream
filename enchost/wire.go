// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package enchost runs a hardware video encoder in a child process.
//
// Why: NVIDIA's asynchronous H.264 transform crashed the worker at a session's
// end, 5 in 6 before the teardown fix and still 1 in 23 after it, on a native
// thread inside ntdll after every documented teardown step had returned.
// A fault on a thread the encoder made cannot be caught from
// Go, and while that code lives in the worker it takes the control connection
// and the session with it. In a child process it can take only the child.
//
// Shape: the worker starts `streamer.exe encoder-host` with three anonymous
// pipes and nothing else (no name, no socket, no named pipe, no shared
// section: there is nothing another process or a user can open). The worker
// writes pictures to the child's stdin and reads encoded frames from its
// stdout; the child's stderr is a log the worker copies line by line. If the
// child crashes, hangs, says something malformed or cannot open a hardware
// encoder, the worker kills it and encodes the rest of the session itself
// with the software encoder. At a session's end the worker sends Close and
// does not wait: whatever the child's teardown does, the session has ended
// and the worker logs the child's exit code.
//
// This file is the wire format: one byte of type, four bytes of length
// (little endian), then the payload. Every length is bounded by its type
// before a byte of payload is read. Pure Go, no Windows.
package enchost

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Message types. W->C is worker to child, C->W child to worker.
const (
	MsgOpen   byte = 1 // W->C: JSON Open
	MsgOpened byte = 2 // C->W: JSON Opened
	MsgFrame  byte = 3 // W->C: FrameHeaderLen bytes of header, then I420 planes, packed
	MsgOut    byte = 4 // C->W: OutHeaderLen bytes of header, then the access unit (may be empty)
	MsgStats  byte = 5 // C->W: JSON, the encoder's own counters
	MsgFail   byte = 6 // C->W: text, the child gives up (the worker falls back)
	MsgClose  byte = 7 // W->C: empty; end the encoder and exit
)

// Limits. A picture is at most MaxSide x MaxSide; an access unit at most
// MaxOut bytes (the largest frame any test run saw was 326 kB); JSON and text
// at most MaxText.
const (
	MaxSide        = 8192
	MaxOut         = 8 << 20
	MaxText        = 64 << 10
	FrameHeaderLen = 4 + 4 + 4 + 4 + 1 + 8 // seq, w, h, bitrate, flags, captured (unix ns)
	OutHeaderLen   = 4 + 1 + 8             // seq, flags, captured (unix ns)
)

// Frame flags.
const (
	FlagKey  byte = 1 // W->C: a key frame is asked for; C->W: this is a key frame
	FlagNone byte = 2 // C->W: the encoder gave nothing for this picture
)

// ErrTooLong: a message is longer than its type allows.
var ErrTooLong = errors.New("enchost: message longer than its type allows")

// ErrUnknown: a type this side does not take.
var ErrUnknown = errors.New("enchost: unknown message type")

// maxLen is the largest payload a message of type t may carry.
func maxLen(t byte) (int, bool) {
	switch t {
	case MsgOpen, MsgOpened, MsgStats, MsgFail:
		return MaxText, true
	case MsgFrame:
		return FrameHeaderLen + I420Size(MaxSide, MaxSide), true
	case MsgOut:
		return OutHeaderLen + MaxOut, true
	case MsgClose:
		return 0, true
	}
	return 0, false
}

// I420Size is the size of a packed I420 picture (stride = width).
func I420Size(w, h int) int { return w*h + 2*(w/2)*(h/2) }

// Write sends one message.
func Write(w io.Writer, t byte, parts ...[]byte) error {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	if m, ok := maxLen(t); !ok {
		return ErrUnknown
	} else if n > m {
		return ErrTooLong
	}
	var h [5]byte
	h[0] = t
	binary.LittleEndian.PutUint32(h[1:], uint32(n))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	for _, p := range parts {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// Read takes one message. buf is reused when it is large enough; the
// returned payload is valid until the next Read with the same buf.
// allowed is the set of types this side takes; anything else is ErrUnknown
// before its payload is read.
func Read(r io.Reader, buf []byte, allowed ...byte) (t byte, payload, nbuf []byte, err error) {
	var h [5]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, buf, err
	}
	t = h[0]
	ok := false
	for _, a := range allowed {
		ok = ok || a == t
	}
	m, known := maxLen(t)
	if !ok || !known {
		return t, nil, buf, fmt.Errorf("%w: %d", ErrUnknown, t)
	}
	n := binary.LittleEndian.Uint32(h[1:])
	if uint64(n) > uint64(m) {
		return t, nil, buf, fmt.Errorf("%w: type %d, %d bytes", ErrTooLong, t, n)
	}
	if cap(buf) < int(n) {
		buf = make([]byte, n)
	}
	payload = buf[:n]
	if _, err = io.ReadFull(r, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return t, nil, buf, err
	}
	return t, payload, buf, nil
}

// FrameHeader is the fixed part of MsgFrame.
type FrameHeader struct {
	Seq        uint32
	W, H       int
	BitrateBps int // 0 = no change
	Key        bool
	CapturedNs int64
}

func (f FrameHeader) Put(b []byte) {
	binary.LittleEndian.PutUint32(b[0:], f.Seq)
	binary.LittleEndian.PutUint32(b[4:], uint32(f.W))
	binary.LittleEndian.PutUint32(b[8:], uint32(f.H))
	binary.LittleEndian.PutUint32(b[12:], uint32(f.BitrateBps))
	b[16] = 0
	if f.Key {
		b[16] = FlagKey
	}
	binary.LittleEndian.PutUint64(b[17:], uint64(f.CapturedNs))
}

// ParseFrame checks a MsgFrame payload and returns its header and planes.
func ParseFrame(p []byte) (FrameHeader, []byte, error) {
	if len(p) < FrameHeaderLen {
		return FrameHeader{}, nil, errors.New("enchost: frame shorter than its header")
	}
	var f FrameHeader
	f.Seq = binary.LittleEndian.Uint32(p[0:])
	w, h := binary.LittleEndian.Uint32(p[4:]), binary.LittleEndian.Uint32(p[8:])
	if w == 0 || h == 0 || w > MaxSide || h > MaxSide || w%2 != 0 || h%2 != 0 {
		return FrameHeader{}, nil, fmt.Errorf("enchost: bad picture size %dx%d", w, h)
	}
	f.W, f.H = int(w), int(h)
	br := binary.LittleEndian.Uint32(p[12:])
	if br > 1<<30 {
		return FrameHeader{}, nil, fmt.Errorf("enchost: bad bitrate %d", br)
	}
	f.BitrateBps = int(br)
	f.Key = p[16]&FlagKey != 0
	f.CapturedNs = int64(binary.LittleEndian.Uint64(p[17:]))
	planes := p[FrameHeaderLen:]
	if len(planes) != I420Size(f.W, f.H) {
		return FrameHeader{}, nil, fmt.Errorf("enchost: %d bytes of picture for %dx%d", len(planes), f.W, f.H)
	}
	return f, planes, nil
}

// OutHeader is the fixed part of MsgOut.
type OutHeader struct {
	Seq        uint32
	Key, None  bool
	CapturedNs int64
}

func (o OutHeader) Put(b []byte) {
	binary.LittleEndian.PutUint32(b[0:], o.Seq)
	b[4] = 0
	if o.Key {
		b[4] |= FlagKey
	}
	if o.None {
		b[4] |= FlagNone
	}
	binary.LittleEndian.PutUint64(b[5:], uint64(o.CapturedNs))
}

// ParseOut checks a MsgOut payload. What a child says is not trusted: a
// frame both "none" and carrying bytes, or a key frame with none, is refused.
func ParseOut(p []byte) (OutHeader, []byte, error) {
	if len(p) < OutHeaderLen {
		return OutHeader{}, nil, errors.New("enchost: output shorter than its header")
	}
	var o OutHeader
	o.Seq = binary.LittleEndian.Uint32(p[0:])
	fl := p[4]
	if fl&^(FlagKey|FlagNone) != 0 {
		return OutHeader{}, nil, fmt.Errorf("enchost: unknown output flags %#x", fl)
	}
	o.Key, o.None = fl&FlagKey != 0, fl&FlagNone != 0
	o.CapturedNs = int64(binary.LittleEndian.Uint64(p[5:]))
	data := p[OutHeaderLen:]
	if o.None && (len(data) > 0 || o.Key) {
		return OutHeader{}, nil, errors.New("enchost: output says none and carries a frame")
	}
	if !o.None && len(data) == 0 {
		return OutHeader{}, nil, errors.New("enchost: empty output not marked none")
	}
	return o, data, nil
}
