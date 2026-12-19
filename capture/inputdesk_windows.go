// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import "github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"

// InputDesktopName (the same open as the capture thread's follow): the name of the desktop that receives input now
// ("Default" while the PC is in use; "Winlogon" when locked, at sign-in or
// on a UAC prompt). "" when it cannot be read: the files worker treats that
// as not Default and refuses, never as in use.
func InputDesktopName() string {
	h, _, _ := procOpenInputDesktop.Call(0, 0, winabi.GENERIC_ALL)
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
