// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && !support

package xfer

import "golang.org/x/sys/windows"

// deviceOf: what a drive letter ("C:") stands for. letter_support_windows.go is the other half.
func deviceOf(letter string) (string, error) {
	name, err := windows.UTF16PtrFromString(letter)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}
