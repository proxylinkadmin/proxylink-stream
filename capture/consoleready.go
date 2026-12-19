// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "fmt"

// consoleVerdict (device signals; package pcready's check 2): the pure half of ConsoleReady.
// own: this process's session id (ok false: it could not be read). active: the active console
// session (noSession: none is attached, e.g. between two fast user switches). desk: the name of
// the desktop that receives input ("" = it could not be opened or named).
//
// nil only when this worker is IN the console session and the input desktop opens: what Desktop
// Duplication needs before it can be made. Any name passes ("Winlogon" at the lock or sign-in
// screen too: that is a screen the stream shows). It reads no pixel and makes no duplication.
func consoleVerdict(own uint32, ownOK bool, active uint32, desk string) error {
	const noSession = 0xFFFFFFFF
	switch {
	case !ownOK:
		return fmt.Errorf("this process's session could not be read")
	case own == 0:
		// Written as a rule, not left to the comparison below. Session 0 is
		// the services' session and has no screen; Windows never makes it the console today.
		return fmt.Errorf("the worker is in session 0 (the services' session), which has no screen")
	case active == noSession:
		return fmt.Errorf("no console session is attached")
	case own != active:
		return fmt.Errorf("the worker is in session %d, the console is session %d", own, active)
	case desk == "":
		return fmt.Errorf("the input desktop could not be opened")
	}
	return nil
}

// readyDesktopAccess: what ConsoleReady asks of OpenInputDesktop:
// DESKTOP_READOBJECTS and nothing else. The question is only "does it open"; the worker asks it
// every 5 s for its whole life, and GENERIC_ALL there was more than a readiness question should
// hold (and an object-access audit event of full access every 5 s where auditing is on). The
// capture thread's own open (follower.follow) keeps GENERIC_ALL: it attaches to the desktop.
// So this check proves a little less than the session's open; a SYSTEM worker is granted both.
const readyDesktopAccess = 0x0001
