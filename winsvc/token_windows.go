// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The worker's restricted token. See privs.go for what
// is kept and why.

var (
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
	procLookupPrivilegeNameW  = advapi32.NewProc("LookupPrivilegeNameW")
)

// privileges: the LUIDs and attributes of every privilege in t.
func privileges(t windows.Token) ([]windows.LUIDAndAttributes, error) {
	var n uint32
	_ = windows.GetTokenInformation(t, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return nil, errors.New("GetTokenInformation(TokenPrivileges): no size")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return nil, fmt.Errorf("GetTokenInformation(TokenPrivileges): %w", err)
	}
	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	all := unsafe.Slice(&tp.Privileges[0], tp.PrivilegeCount)
	return append([]windows.LUIDAndAttributes(nil), all...), nil
}

func privilegeName(l windows.LUID) string {
	var n uint32 = 64
	b := make([]uint16, n)
	r, _, _ := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&l)), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return fmt.Sprintf("luid:%d:%d", l.HighPart, l.LowPart)
	}
	return windows.UTF16ToString(b[:n])
}

func keepLUIDs() ([]windows.LUID, error) {
	var out []windows.LUID
	for _, name := range WorkerKeep {
		var l windows.LUID
		p, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, p, &l); err != nil {
			return nil, fmt.Errorf("LookupPrivilegeValue(%s): %w", name, err)
		}
		out = append(out, l)
	}
	return out, nil
}

func names(ps []windows.LUIDAndAttributes) []string {
	var out []string
	for _, p := range ps {
		out = append(out, privilegeName(p.Luid))
	}
	return out
}

// restrictedWorkerToken: a primary token like src with every privilege but
// WorkerKeep DELETED, read back: an error (and so no worker) when anything
// else is left. src must be a primary token; the result is the caller's to
// close.
func restrictedWorkerToken(src windows.Token) (windows.Token, error) {
	have, err := privileges(src)
	if err != nil {
		return 0, err
	}
	keep, err := keepLUIDs()
	if err != nil {
		return 0, err
	}
	var haveL []windows.LUID
	for _, p := range have {
		haveL = append(haveL, p.Luid)
	}
	var del []windows.LUIDAndAttributes
	for _, l := range dropAllBut(haveL, keep) {
		del = append(del, windows.LUIDAndAttributes{Luid: l})
	}
	var delp uintptr
	if len(del) > 0 {
		delp = uintptr(unsafe.Pointer(&del[0]))
	}
	var out windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(src), 0, 0, 0, uintptr(len(del)), delp, 0, 0, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	left, err := privileges(out)
	if err != nil {
		out.Close()
		return 0, err
	}
	if extra := ExtraPrivileges(names(left)); len(extra) > 0 {
		out.Close()
		return 0, fmt.Errorf("the restricted token still holds %s: no worker", strings.Join(extra, ", "))
	}
	return out, nil
}

// integrity: the token's integrity level as a word.
func integrity(t windows.Token) string {
	var n uint32
	_ = windows.GetTokenInformation(t, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return "unknown"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return "unknown"
	}
	ml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	switch s := ml.Label.Sid.String(); s {
	case "S-1-16-16384":
		return "system"
	case "S-1-16-12288":
		return "high"
	case "S-1-16-8192":
		return "medium"
	case "S-1-16-4096":
		return "low"
	default:
		return s
	}
}

// WorkerTokenCheck is the worker's own look at its token, the first thing it
// does: one line for worker.log naming the user, integrity and every
// privilege, then every privilege WorkerKeep does not allow REMOVED. An
// error when one cannot be removed: the worker must then end.
func WorkerTokenCheck(logf func(string, ...any)) error {
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, &t); err != nil {
		return fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer t.Close()
	user := "unknown"
	if u, err := t.GetTokenUser(); err == nil {
		user = u.User.Sid.String()
	}
	have, err := privileges(t)
	if err != nil {
		return err
	}
	logf("worker: token user %s, integrity %s, privileges [%s]", user, integrity(t), strings.Join(names(have), " "))
	var rm []windows.LUIDAndAttributes
	for _, p := range have {
		if len(ExtraPrivileges([]string{privilegeName(p.Luid)})) > 0 {
			rm = append(rm, windows.LUIDAndAttributes{Luid: p.Luid, Attributes: windows.SE_PRIVILEGE_REMOVED})
		}
	}
	if len(rm) == 0 {
		return nil
	}
	logf("worker: %d privileges the service should have deleted are here: removing them (the service's restriction did not hold)", len(rm))
	b := make([]byte, 4+len(rm)*int(unsafe.Sizeof(rm[0])))
	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&b[0]))
	tp.PrivilegeCount = uint32(len(rm))
	copy(unsafe.Slice(&tp.Privileges[0], len(rm)), rm)
	if err := windows.AdjustTokenPrivileges(t, false, tp, 0, nil, nil); err != nil {
		return fmt.Errorf("AdjustTokenPrivileges: %w", err)
	}
	left, err := privileges(t)
	if err != nil {
		return err
	}
	if extra := ExtraPrivileges(names(left)); len(extra) > 0 {
		return fmt.Errorf("still holds %s after the removal", strings.Join(extra, ", "))
	}
	logf("worker: privileges now [%s]", strings.Join(names(left), " "))
	return nil
}
