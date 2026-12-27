// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && !support

package winproc

import "path/filepath"

// ownDir: where StartOwn starts: the program's own folder.
func ownDir(exe string) (string, error) { return filepath.Dir(exe), nil }
