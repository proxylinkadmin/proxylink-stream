// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package enchost

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// hideWindow: the child is a console program started by a worker that has
// no console; without CREATE_NO_WINDOW Windows would open a console window
// for it on the user's desktop.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}
