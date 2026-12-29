// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func infoEx(level, sid, flags uint32, n int) []byte {
	b := make([]byte, n)
	binary.LittleEndian.PutUint32(b, level)
	if n >= 12 {
		binary.LittleEndian.PutUint32(b[8:], sid)
	}
	if n >= 20 {
		binary.LittleEndian.PutUint32(b[16:], flags)
	}
	return b
}

// The lock screen of Server 2022 / Windows 10 and 11 is on the Default
// desktop; "Default" must not read as "in use" while the session says LOCK.
func TestLockScreenOnDefaultIsNotInUse(t *testing.T) {
	def := func() string { return "Default" }
	const n = 8 + 4 + 4 + 4 + 2*(33+21+18) + 4 + 8*5 // WTSINFOEXW's size is more than we read
	for _, c := range []struct {
		b    []byte
		want string
	}{
		{infoEx(1, 1, 1, n), "Default"},                   // unlocked, on Default: in use
		{infoEx(1, 1, 0, n), DeskSessionLocked},           // the lock screen, on Default (as seen on Server 2022)
		{infoEx(1, 1, 0xFFFFFFFF, n), DeskSessionUnknown}, // WTS_SESSIONSTATE_UNKNOWN
		{infoEx(1, 1, 2, n), DeskSessionUnknown},
		{infoEx(1, 2, 1, n), DeskSessionUnknown}, // another session's answer
		{infoEx(2, 1, 1, n), DeskSessionUnknown}, // another level
		{infoEx(1, 1, 1, 19), DeskSessionUnknown},
		{nil, DeskSessionUnknown},
	} {
		if got := filesDesktop(sessionLockWord(c.b, 1), def); got != c.want {
			t.Errorf("%x: %q, want %q", c.b[:min(len(c.b), 20)], got, c.want)
		}
	}
	// unlocked but on Winlogon (a UAC prompt, the password box): not in use
	if got := filesDesktop(sessionLockWord(infoEx(1, 1, 1, n), 1), func() string { return "Winlogon" }); got != "Winlogon" {
		t.Errorf("unlocked on Winlogon: %q", got)
	}
}

// The PC's files worker is given the session-aware function, never the
// desktop name alone.
func TestMainWiresTheSessionLock(t *testing.T) {
	b, err := os.ReadFile("../cmd/streamer/main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "FilesDesktop: capture.FilesDesktopName") || strings.Contains(s, "FilesDesktop: capture.InputDesktopName") {
		t.Fatal("the files worker does not follow the session's lock state")
	}
	w, err := os.ReadFile("sessionlock_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, need := range []string{"WTSQuerySessionInformationW", "wtsSessionInfoEx", "ProcessIdToSessionId", "WTSFreeMemory", "sessionLockWord(", "return SessionLock(sid)"} {
		if !strings.Contains(string(w), need) {
			t.Errorf("sessionlock_windows.go lacks %s", need)
		}
	}
}
