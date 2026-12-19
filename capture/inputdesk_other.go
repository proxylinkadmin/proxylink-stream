// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package capture

// InputDesktopName: off Windows there is no input desktop; the tests give
// the files worker their own.
func InputDesktopName() string { return "Default" }
