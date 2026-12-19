// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package enchost

// HardenLoader: Windows only (the loader's search order and image policy).
func HardenLoader(string) error { return nil }

// TokenReport: Windows only.
func TokenReport() string { return "not Windows" }
