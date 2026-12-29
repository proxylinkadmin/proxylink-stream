// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi32                        = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
)

// sessionLock: the lock word of THIS process's session (the worker runs in
// the console user's session it captures), from WTSSessionInfoEx.
func sessionLock() string {
	var sid uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid) != nil {
		return DeskSessionUnknown
	}
	return SessionLock(sid)
}

// SessionLock: the lock word of the Windows session sid, "" when Windows says that it is unlocked. The service
// of a support session asks it for the session it is pinned to.
func SessionLock(sid uint32) string {
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0 /* WTS_CURRENT_SERVER_HANDLE */, uintptr(sid), wtsSessionInfoEx,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return DeskSessionUnknown
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return sessionLockWord(unsafe.Slice(buf, n), sid)
}

// FilesDesktopName: what the files worker follows. "Default" only when
// the session says unlocked AND the input desktop is Default; the session's
// lock word otherwise (DeskSessionLocked, DeskSessionUnknown) or the input
// desktop's name ("Winlogon", "" when it cannot be read).
func FilesDesktopName() string { return filesDesktop(sessionLock(), InputDesktopName) }
