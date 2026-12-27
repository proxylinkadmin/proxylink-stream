// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package xfer

// PlatformActFS: none off Windows (the tests use MemFS).
func PlatformActFS() ActFS { return nil }

// RecycleCaller: there is no shell to call.
func RecycleCaller([]string) int { return notReached }
