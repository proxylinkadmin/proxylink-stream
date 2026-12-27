// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package capture

// ConsoleReady: there is no console capture off Windows, so never ready.
func ConsoleReady() error { return ErrUnsupported }

// HasConsole: there is no console to lose off Windows.
func HasConsole() bool { return true }
