// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package notice

import "errors"

func Language() string { return "en" }

func Show(text, mark string) error { return errors.New("notice: only built for Windows") }

func ShowSupport(text, mark, lang string) error {
	return errors.New("notice: only built for Windows")
}
