// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package supportsvc

import "golang.org/x/sys/windows"

// EndsLast: at a sign-out Windows ends the programs of a session by their level, the highest first; 0x280 is everybody's. The
// worker and its notice go last, so the support tool, whose window is asked before that, can still say that its person
// signs out, and the worker can tell our server that its picture ends (signsOut).
func EndsLast() error { return windows.SetProcessShutdownParameters(0x100, 0) }
