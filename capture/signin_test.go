// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func wtsAnswer(sid, state uint32, user, domain string, logon uint64) []byte {
	b := make([]byte, 224)
	binary.LittleEndian.PutUint32(b, 1)
	binary.LittleEndian.PutUint32(b[8:], sid)
	binary.LittleEndian.PutUint32(b[12:], state)
	for at, s := range map[int]string{86: user, 128: domain} {
		for i, u := range utf16.Encode([]rune(s)) {
			binary.LittleEndian.PutUint16(b[at+2*i:], u)
		}
	}
	binary.LittleEndian.PutUint64(b[168:], logon)
	return b
}

func TestSignInIsWhoAndWhen(t *testing.T) {
	maria, active, ok := signInOf(wtsAnswer(3, 0, "maria", "PC", 100), 3)
	if ok != Somebody || !active || maria == (SignIn{}) {
		t.Fatal(maria, active, ok)
	}
	same := wtsAnswer(3, 0, "maria", "PC", 100)
	same[86+2*7] = 'x' // behind the end of the name
	if again, _, _ := signInOf(same, 3); again != maria {
		t.Error("what stands behind the name counts")
	}
	if away, active, ok := signInOf(wtsAnswer(3, 4, "maria", "PC", 100), 3); ok != Somebody || active || away != maria {
		t.Error("disconnected: the same sign-in, and not active")
	}
	for name, b := range map[string][]byte{
		"another person":          wtsAnswer(3, 0, "nikos", "PC", 100),
		"of another domain":       wtsAnswer(3, 0, "maria", "OFFICE", 100),
		"signed in again":         wtsAnswer(3, 0, "maria", "PC", 101),
		"the letters shared anew": wtsAnswer(3, 0, "mariaP", "C", 100),
	} {
		if who, _, ok := signInOf(b, 3); ok != Somebody || who == maria {
			t.Errorf("%s counts as the same", name)
		}
	}
	level := wtsAnswer(3, 0, "maria", "PC", 100)
	level[0] = 2
	for _, b := range [][]byte{wtsAnswer(3, 1, "", "", 0), wtsAnswer(3, 0, "", "", 100), wtsAnswer(3, 0, "", "PC", 0)} {
		if who, _, seat := signInOf(b, 3); seat != Nobody || who != (SignIn{}) {
			t.Errorf("the sign-in screen: %v", seat)
		}
	}
	for name, b := range map[string][]byte{"no time": wtsAnswer(3, 0, "maria", "PC", 0),
		"another session's answer": wtsAnswer(4, 0, "maria", "PC", 100), "short": level[:170], "another level": level, "nothing": nil} {
		if who, active, ok := signInOf(b, 3); ok != NotKnown || active || who != (SignIn{}) {
			t.Errorf("%s: %v %v", name, active, ok)
		}
	}
	if (SignIn{}).Shows(1) || (SignIn{}).At(1) || AtSignInScreen(1) {
		t.Error("no sign-in shows")
	}
}

// Not one picture of a person's desktop through the worker that shows the sign-in screen, and none when Windows
// names no desktop.
func TestTheSignInScreensDesktops(t *testing.T) {
	for name, want := range map[string]bool{"Winlogon": true, "winlogon": true, "Screen-saver": true, "Default": false, "default": false, "": false, "other": false} {
		if signInDesktop(name) != want {
			t.Errorf("%q: not %v", name, want)
		}
	}
}

func TestASignInIsGoneOnlyWhenWindowsSaysSo(t *testing.T) {
	maria, nikos := SignIn{'m'}, SignIn{'n'}
	for name, c := range map[string]struct {
		listed   bool
		at       SignIn
		seat     Seat
		gone, ok bool
	}{
		"still there":                   {true, maria, Somebody, false, true},
		"the session ended":             {false, SignIn{}, NotKnown, true, true},
		"the sign-in screen is there":   {true, SignIn{}, Nobody, true, true},
		"another person has the number": {true, nikos, Somebody, true, true},
		"Windows does not say":          {true, SignIn{}, NotKnown, false, false},
	} {
		if gone, ok := goneFrom(maria, c.listed, c.at, c.seat); gone != c.gone || ok != c.ok {
			t.Errorf("%s: %v %v", name, gone, ok)
		}
	}
}
