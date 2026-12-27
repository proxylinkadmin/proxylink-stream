// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

var (
	user32                        = windows.NewLazySystemDLL("user32.dll")
	procOpenInputDesktop          = user32.NewProc("OpenInputDesktop")
	procSetThreadDesktop          = user32.NewProc("SetThreadDesktop")
	procCloseDesktop              = user32.NewProc("CloseDesktop")
	procGetUserObjectInformationW = user32.NewProc("GetUserObjectInformationW")
	procSetProcessDPIAware        = user32.NewProc("SetProcessDPIAware")
	procGetSystemMetrics          = user32.NewProc("GetSystemMetrics")
	procGetDC                     = user32.NewProc("GetDC")
	procReleaseDC                 = user32.NewProc("ReleaseDC")
)

// follower keeps ONE OS thread attached to the input desktop: the desktop
// that receives the keyboard right now ("Default" while a user works,
// "Winlogon" on the lock screen, the sign-in screen and a UAC prompt).
//
// Rules it lives by:
//   - every method is called on the same OS thread (the capturer's worker,
//     which is locked to its thread for life);
//   - that thread owns no window and no hook, or SetThreadDesktop fails
//     (Microsoft's documentation of SetThreadDesktop);
//   - a process that is not LocalSystem cannot open the Winlogon desktop:
//     attach then fails, the old desktop stays, and the caller counts it.
//
// Access: the desktop is opened with GENERIC_ALL, which is what WebRTC's
// desktop_capture asks for in effect and what a LocalSystem process is
// granted. Asking for less (read-only rights) is the right later step; it was
// not tried because nothing here has run on Windows and a too-narrow mask
// would show up as an unexplained access-denied from DuplicateOutput.
type follower struct {
	h       uintptr
	name    string
	checked time.Time
	// at: the Windows call this thread is about to make, for the session's watchdog. It lives here
	// because every backend holds the follower of its thread.
	at *doing.Mark
	// ending: nobody needs a picture any more (Ender). Set from any goroutine.
	ending atomic.Bool
}

func desktopName(h uintptr) (string, error) {
	var buf [256]uint16
	var need uint32
	r, _, e := procGetUserObjectInformationW.Call(h, winabi.UOI_NAME,
		uintptr(unsafe.Pointer(&buf[0])), unsafe.Sizeof(buf), uintptr(unsafe.Pointer(&need)))
	if r == 0 {
		return "", fmt.Errorf("GetUserObjectInformation: %w", e)
	}
	return syscall.UTF16ToString(buf[:]), nil
}

// follow attaches the calling thread to the input desktop if it is not on it
// already. changed = the thread is on another desktop than before the call.
// With force false it looks at most every 100 ms.
func (f *follower) follow(force bool) (changed bool, err error) {
	now := time.Now()
	if !force && f.h != 0 && now.Sub(f.checked) < 100*time.Millisecond {
		return false, nil
	}
	f.checked = now
	f.at.Set("OpenInputDesktop")
	h, _, e := procOpenInputDesktop.Call(0, 0, winabi.GENERIC_ALL)
	if h == 0 {
		return false, fmt.Errorf("OpenInputDesktop: %w", e)
	}
	name, err := desktopName(h)
	if err != nil {
		procCloseDesktop.Call(h)
		return false, err
	}
	if f.h != 0 && name == f.name {
		procCloseDesktop.Call(h)
		return false, nil
	}
	f.at.Set("SetThreadDesktop")
	if r, _, e := procSetThreadDesktop.Call(h); r == 0 {
		procCloseDesktop.Call(h)
		return false, fmt.Errorf("SetThreadDesktop(%s): %w", name, e)
	}
	if f.h != 0 {
		procCloseDesktop.Call(f.h)
	}
	f.h, f.name = h, name
	return true, nil
}

func (f *follower) close() {
	// The thread ends with its goroutine right after this, so it is not moved
	// back to another desktop first; the handle is closed by process exit if
	// CloseDesktop refuses it while the thread is still on it.
	if f.h != 0 {
		procCloseDesktop.Call(f.h)
		f.h = 0
	}
}
