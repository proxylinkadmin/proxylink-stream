// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import (
	"encoding/binary"
	"encoding/json"
)

// Codec preferences the server may name in a start.
const (
	CodecAuto = 0
	CodecH264 = 1
	CodecVP8  = 2
)

// Start is the server's "start a session" (relay -> PC). The PC answers with
// a fresh nonce and captures NOTHING until a grant over that nonce verifies.
type Start struct {
	Session   [16]byte
	Link      uint64
	MediaPort uint16 // the server's UDP port on the SAME address the PC dialled
	Codec     byte
	MaxKbps   uint32
}

const StartLen = 16 + 8 + 2 + 1 + 4

func (s Start) Marshal() []byte {
	b := make([]byte, StartLen)
	copy(b, s.Session[:])
	binary.BigEndian.PutUint64(b[16:], s.Link)
	binary.BigEndian.PutUint16(b[24:], s.MediaPort)
	b[26] = s.Codec
	binary.BigEndian.PutUint32(b[27:], s.MaxKbps)
	return b
}

func ParseStart(b []byte) (Start, bool) {
	var s Start
	if len(b) != StartLen {
		return s, false
	}
	copy(s.Session[:], b)
	s.Link = binary.BigEndian.Uint64(b[16:])
	s.MediaPort = binary.BigEndian.Uint16(b[24:])
	s.Codec = b[26]
	s.MaxKbps = binary.BigEndian.Uint32(b[27:])
	return s, s.MediaPort != 0 && s.Codec <= CodecVP8
}

// Hello is the PC's first message after a verified grant.
type Hello struct {
	Proto   int    `json:"proto"`
	Codec   string `json:"codec"` // "H264" or "VP8"
	Fmtp    string `json:"fmtp"`
	W       int    `json:"w"`
	H       int    `json:"h"`
	FPS     int    `json:"fps"`
	Encoder string `json:"encoder"`
	Capture string `json:"capture"`
	UDPPort uint16 `json:"udp_port"` // the PC's own UDP source port for this session
	SSRC    uint32 `json:"ssrc"`
	// Input: "scancode" when this build injects, "none" for the
	// view-only build. Gen: the picture generation clicks must name.
	Input  string `json:"input"`
	Gen    uint16 `json:"gen"`
	Notice string `json:"notice"` // what the notice did: shown | no_user | failed | not_in_this_build
	// Outputs: 1 when this PC lists its screens (InputState.Out) and shows another one when asked
	// (package input, KindOutput). Absent: one screen, the main one, as before.
	Outputs int `json:"outputs,omitempty"`
	// Seats: how many people this PC takes on one picture (TypeSeat). Absent: one, as before.
	Seats int `json:"seats,omitempty"`
	// Lock: 1 when this PC locks itself when asked (package input, KindLock). Absent: it cannot.
	Lock int `json:"lock,omitempty"`
}

// InputState is the PC's word about input, sent when it changes.
type InputState struct {
	Desktop string `json:"desktop"` // "Default", or the secure desktop's name
	Secure  bool   `json:"secure"`  // input is dropped
	Gen     uint16 `json:"gen"`
	Layout  string `json:"layout"` // the PC's keyboard layout, e.g. "EL 0408"
	SAS     string `json:"sas"`    // the PC's software Ctrl+Alt+Del policy, as read: unset|none|services|ease|services_and_ease|unknown
	// Hold: after a change of the input desktop (to Windows' secure screen or back), "wait" while
	// nothing is applied, then "click" while keys and typed text wait for a click on the picture;
	// "" otherwise (input.HoldWord). Secure stays true during "wait" only.
	Hold string `json:"hold,omitempty"`
	// W, H: the size of the picture clicks are mapped to under Gen (the encoded picture). They
	// change when the screen changes resolution and the session goes on. 0 = not said.
	W int `json:"w,omitempty"`
	H int `json:"h,omitempty"`
	// Out: the PC's screens, which one the picture shows and from which RTP timestamp, as one word
	// (package screens, Text: numbers only, at most screens.MaxText characters). It rides THIS
	// message so that a generation and the screen it belongs to can never arrive apart. Absent:
	// not said (one screen, or a PC that does not list them). A reader that does not know the
	// field ignores it; with it the whole message stays under 512 bytes (a test holds that).
	Out string `json:"out,omitempty"`
	// Held: somebody else on this picture holds a key or a mouse button down. Never while one
	// person is alone.
	Held bool `json:"held,omitempty"`
}

func (s InputState) Marshal() []byte { b, _ := json.Marshal(s); return b }

// NonceLen of the nonce message: session, nonce, box key.
const NonceMsgLen = 16 + 32 + 32

func (h Hello) Marshal() []byte { b, _ := json.Marshal(h); return b }

func U32(v uint32) []byte { var b [4]byte; binary.BigEndian.PutUint32(b[:], v); return b[:] }

func ParseU32(b []byte) (uint32, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}
