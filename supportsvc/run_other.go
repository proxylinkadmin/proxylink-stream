// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package supportsvc

import "errors"

func RunService(func(*Log)) error { return errors.New("supportsvc: Windows only") }
func ActiveConsole() uint32       { return NoSession }
