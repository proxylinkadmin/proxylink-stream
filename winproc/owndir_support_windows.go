// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && support

package winproc

import "golang.org/x/sys/windows"

// ownDir: where StartOwn starts. The support program lies in a folder that is closed to users, and what
// StartOwn starts runs as one: it would work in a folder it may not open.
func ownDir(string) (string, error) { return windows.GetSystemDirectory() }
