// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SessionSignIn: who is signed in at the Windows session sid, and is it active.
func SessionSignIn(sid uint32) (who SignIn, active bool, seat Seat) {
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0 /* WTS_CURRENT_SERVER_HANDLE */, uintptr(sid), wtsSessionInfoEx,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return who, false, NotKnown
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return signInOf(unsafe.Slice(buf, n), sid)
}

// SignInReady: ConsoleReady for a worker that is pinned to a Remote Desktop session: is it in that session, does the
// session show that sign-in, and does its input desktop open?
func SignInReady(sid uint32, who SignIn) error {
	var own uint32
	switch err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own); {
	case err != nil || own != sid || own == 0:
		return errors.New("the worker is not in the session it is pinned to")
	case !who.Shows(sid):
		return errors.New("the session is not active, or another person is signed in there")
	case readyDesktop() == "":
		return errors.New("the input desktop could not be opened")
	}
	return nil
}

// InputDesktop: the name of the desktop that has the input now, asked with the least access; "" when Windows did not say.
func InputDesktop() string {
	h, _, _ := procOpenInputDesktop.Call(0, 0, readyDesktopAccess)
	if h == 0 {
		return ""
	}
	defer procCloseDesktop.Call(h)
	n, err := desktopName(h)
	if err != nil {
		return ""
	}
	return n
}

// SignInGone: did the sign-in who, which had session sid, end? ok false: Windows did not say.
func SignInGone(sid uint32, who SignIn) (gone, ok bool) {
	var list *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &list, &n); err != nil || n == 0 {
		return false, false // there is always session 0
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(list)))
	listed := false
	for _, s := range unsafe.Slice(list, n) {
		listed = listed || s.SessionID == sid
	}
	at, _, seat := SessionSignIn(sid)
	return goneFrom(who, listed, at, seat)
}
