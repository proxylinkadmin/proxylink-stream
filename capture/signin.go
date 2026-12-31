// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

// SignIn: one sign-in at one Windows session: who, and when. Windows gives the number of a session that ended to
// the next one, so the number alone could become somebody else's screen. It is a hash, so that no name is
// written or handed on. The zero value is no sign-in.
type SignIn [32]byte

// wtsActive: WTS_CONNECTSTATE_CLASS WTSActive: somebody sits in front of this session, at the PC or through Remote
// Desktop. A session whose Remote Desktop window was closed is WTSDisconnected.
const wtsActive = 0

// Where WTSINFOEX_LEVEL1_W has them, counted from the start of WTSINFOEXW (see sessionlock.go): the names are
// WCHAR[33], [21] and [18] from byte 20 on, and LogonTime is the first LARGE_INTEGER after them.
const (
	wtsUserAt  = 86
	wtsNamesTo = 164
	wtsLogonAt = 168
)

// Seat is Windows' answer to "who is signed in at that session". What Windows did not say is never "nobody": a
// sign-in screen may be shown, and a screen of which nothing is known may not.
type Seat byte

const (
	NotKnown Seat = iota // Windows did not say
	Nobody               // the session is there and nobody is signed in: the sign-in screen
	Somebody
)

// signInOf: from the bytes Windows returned for session sid: the sign-in, and is the session active.
func signInOf(b []byte, sid uint32) (who SignIn, active bool, seat Seat) {
	if len(b) < wtsLogonAt+8 || binary.LittleEndian.Uint32(b) != 1 || binary.LittleEndian.Uint32(b[8:]) != sid {
		return who, false, NotKnown
	}
	active = binary.LittleEndian.Uint32(b[12:]) == wtsActive
	logon := b[wtsLogonAt : wtsLogonAt+8]
	if binary.LittleEndian.Uint16(b[wtsUserAt:]) == 0 {
		return who, active, Nobody
	}
	if binary.LittleEndian.Uint64(logon) == 0 {
		return who, false, NotKnown
	}
	// up to each name's end only: what stands behind it is not Windows' word
	h := sha256.New()
	for _, r := range [][2]int{{wtsUserAt, 128}, {128, wtsNamesTo}} {
		for i := r[0]; i < r[1] && (b[i] != 0 || b[i+1] != 0); i += 2 {
			h.Write(b[i : i+2])
		}
		h.Write([]byte{0, 0})
	}
	h.Write(logon)
	return SignIn(h.Sum(nil)), active, Somebody
}

// Shows: is that sign-in in front of its session now? No answer is a no.
func (s SignIn) Shows(sid uint32) bool {
	who, active, seat := SessionSignIn(sid)
	return seat == Somebody && active && s != SignIn{} && who == s
}

// At: is that sign-in the one at session sid now, whether or not the session is in front of a person? No answer is a no.
func (s SignIn) At(sid uint32) bool {
	who, _, seat := SessionSignIn(sid)
	return seat == Somebody && s != SignIn{} && who == s
}

// AtSignInScreen: nobody is signed in at session sid, and its input desktop is not the one of a person. The number
// of a session that shows the sign-in screen becomes that of the person who signs in there, so both are asked every
// time and nothing is remembered.
func AtSignInScreen(sid uint32) bool {
	if _, _, seat := SessionSignIn(sid); seat != Nobody {
		return false
	}
	return signInDesktop(InputDesktop())
}

// signInDesktop: Windows' own desktops, the sign-in screen and its screen saver. No name is a no.
func signInDesktop(name string) bool {
	return strings.EqualFold(name, "Winlogon") || strings.EqualFold(name, "Screen-saver")
}

// goneFrom: is the sign-in who gone from Windows? sid: the session it had, which it keeps for as long as it lasts.
// listed: Windows' own list has that session. ok false: Windows did not say.
func goneFrom(who SignIn, listed bool, at SignIn, seat Seat) (gone, ok bool) {
	switch {
	case !listed || seat == Nobody:
		return true, true
	case seat == NotKnown:
		return false, false
	}
	return at != who, true
}
