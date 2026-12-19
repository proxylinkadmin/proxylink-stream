// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package crashlog

import "os"

// Install does nothing off Windows: Go writes its own crash to stderr there.
func Install(f *os.File) error { return nil }
