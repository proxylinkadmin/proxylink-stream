// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && support

package xfer

import (
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdllLinks    = windows.NewLazySystemDLL("ntdll.dll")
	procOpenLink  = ntdllLinks.NewProc("NtOpenSymbolicLinkObject")
	procQueryLink = ntdllLinks.NewProc("NtQuerySymbolicLinkObject")
)

// deviceOf: what a drive letter ("C:") stands for, asked of the letter itself. QueryDosDevice opens the whole
// list of the logon's letters first, and in an elevated logon only SYSTEM and Administrators may: a lowered
// token (winsvc/lowtoken_windows.go) would be told nothing of any drive.
//
// The name is the one that opening C:\ looks up: the person's own letters first, then those of the PC. With the
// PC's alone (GLOBAL??) a letter that the person mapped or SUBSTed over one of them would be judged as local and
// then opened as something else. An error is no answer, and the caller takes the letter for not local.
func deviceOf(letter string) (string, error) {
	us, err := windows.NewNTUnicodeString(`\??\` + letter)
	if err != nil {
		return "", err
	}
	oa := &windows.OBJECT_ATTRIBUTES{ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(*oa))
	const query = 1 // SYMBOLIC_LINK_QUERY
	var h windows.Handle
	if r, _, _ := procOpenLink.Call(uintptr(unsafe.Pointer(&h)), query, uintptr(unsafe.Pointer(oa))); r != 0 {
		return "", windows.NTStatus(r)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	to := windows.NTUnicodeString{MaximumLength: uint16(2 * len(buf)), Buffer: &buf[0]}
	if r, _, _ := procQueryLink.Call(uintptr(h), uintptr(unsafe.Pointer(&to)), 0); r != 0 {
		return "", windows.NTStatus(r)
	}
	u := buf[:to.Length/2]
	if slices.Contains(u, 0) { // Windows would open all of it, and we would judge the first part
		return "", windows.ERROR_INVALID_NAME
	}
	return windows.UTF16ToString(u), nil
}
