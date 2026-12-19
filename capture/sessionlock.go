// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "encoding/binary"

// On Windows Server 2022 (and Windows
// 10/11) the lock screen ("Press Ctrl+Alt+Delete to unlock", LockApp) is on
// the DEFAULT desktop; the input desktop is "Winlogon" only while the
// password box is up. So "not Default" is not "locked", and uploads went on
// on a locked PC. The files worker now asks the SESSION's own lock state, the
// documented one, and is in use only when the session says UNLOCKED and the
// input desktop is Default (FilesDesktopName). Anything else, an error
// included, is "not in use": the worker's locked-PC rule then pauses,
// refuses and aborts at the grace exactly as for a Winlogon desktop.
//
// The source (Microsoft's documentation of wtsapi32):
//   - WTSQuerySessionInformationW with WTSInfoClass = WTSSessionInfoEx (25)
//     returns a WTSINFOEXW: DWORD Level (1), then the union, whose
//     WTSINFOEX_LEVEL1_W starts with ULONG SessionId, WTS_CONNECTSTATE_CLASS
//     SessionState, LONG SessionFlags. The union holds a LARGE_INTEGER, so it
//     starts at offset 8: SessionId at 8, SessionState at 12, SessionFlags
//     at 16 (x64 and x86 alike).
//   - SessionFlags: WTS_SESSIONSTATE_LOCK (0), WTS_SESSIONSTATE_UNLOCK (1),
//     WTS_SESSIONSTATE_UNKNOWN (0xFFFFFFFF). The page notes that on Windows 7
//     and Server 2008 R2 the meaning of LOCK and UNLOCK is reversed by a code
//     defect; we do not run there, and that reversal would read as "locked"
//     while in use: files refused, never allowed on a locked PC.
// https://learn.microsoft.com/windows/win32/api/wtsapi32/ns-wtsapi32-wtsinfoex_level1_w
// https://learn.microsoft.com/windows/win32/api/wtsapi32/nf-wtsapi32-wtsquerysessioninformationw

const (
	wtsSessionInfoEx      = 25 // WTS_INFO_CLASS WTSSessionInfoEx
	wtsSessionStateUnlock = 1  // WTS_SESSIONSTATE_UNLOCK
	// DeskSessionLocked / DeskSessionUnknown: what FilesDesktopName says
	// instead of a desktop name; neither is "Default", so the worker treats
	// both as locked. Distinct words for the worker's stats on the VM.
	DeskSessionLocked  = "session-locked"
	DeskSessionUnknown = "session-lock-unknown"
)

// sessionLockWord: from the bytes WTSQuerySessionInformationW returned for
// session sid: "" when the session says UNLOCKED, else DeskSessionLocked
// (it says LOCK) or DeskSessionUnknown (anything else: too short, another
// level, another session, UNKNOWN, a value we do not know).
func sessionLockWord(b []byte, sid uint32) string {
	if len(b) < 20 || binary.LittleEndian.Uint32(b) != 1 || binary.LittleEndian.Uint32(b[8:]) != sid {
		return DeskSessionUnknown
	}
	switch binary.LittleEndian.Uint32(b[16:]) {
	case wtsSessionStateUnlock:
		return ""
	case 0:
		return DeskSessionLocked
	}
	return DeskSessionUnknown
}

// filesDesktop: the session's lock word first, then the input desktop's
// name. "Default" only when unlocked AND on the Default desktop.
func filesDesktop(lockWord string, desk func() string) string {
	if lockWord != "" {
		return lockWord
	}
	return desk()
}
