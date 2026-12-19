// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package xfer

// PlatformFS: the helper's file system; none off Windows (the tests use MemFS).
func PlatformFS() FS { return nil }
