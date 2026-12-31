// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows && support

package xfer

import "errors"

// FullRights: Windows only (the tests have a file system of their own that says it).
func FullRights(uintptr) error { return errors.New("not Windows") }
