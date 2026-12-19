// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package capture

func open(string) (Capturer, error) { return nil, ErrUnsupported }
