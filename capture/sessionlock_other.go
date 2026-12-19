// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package capture

// FilesDesktopName: off Windows there is no session lock; the tests give the
// files worker their own.
func FilesDesktopName() string { return filesDesktop("", InputDesktopName) }
