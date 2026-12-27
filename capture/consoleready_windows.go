// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import "golang.org/x/sys/windows"

// ConsoleReady: is this worker where a capture of the console could start? Two session ids and one
// OpenInputDesktop with the least access (readyDesktopAccess), closed again; see consoleVerdict.
func ConsoleReady() error {
	var own uint32
	err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own)
	return consoleVerdict(own, err == nil, windows.WTSGetActiveConsoleSessionId(), readyDesktop())
}

// HasConsole: this process's session has the console now. Two numbers Windows has at hand; true when it does
// not say which session this is.
func HasConsole() bool {
	var own uint32
	return windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own) != nil || own == windows.WTSGetActiveConsoleSessionId()
}

// readyDesktop: "" when the input desktop does not open with readyDesktopAccess; else its name,
// or a stand-in when it opened and could not be named (opening is the whole question).
func readyDesktop() string {
	h, _, _ := procOpenInputDesktop.Call(0, 0, readyDesktopAccess)
	if h == 0 {
		return ""
	}
	defer procCloseDesktop.Call(h)
	if n, err := desktopName(h); err == nil && n != "" {
		return n
	}
	return "(opened; its name could not be read)"
}
