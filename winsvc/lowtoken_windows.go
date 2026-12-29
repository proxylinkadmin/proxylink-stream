// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The token of the files processes in a support session. Windows gives an administrator a plain token and
// keeps the elevated one aside, but not with UAC off and not for the built-in Administrator: there the
// person's only token is elevated. Then the processes get a lowered copy: the powerful groups count only as
// "deny", no privilege but the one everybody has, integrity Medium, new files belong to the person. The copy
// is read back, and one that is still elevated is no token. What counts as elevated: elevated.go.

const (
	disableMaxPrivilege = 0x1 // all but SeChangeNotifyPrivilege
	onlyPrivilege       = "SeChangeNotifyPrivilege"
)

func tokenInfo(t windows.Token, class uint32) ([]byte, error) {
	var n uint32
	_ = windows.GetTokenInformation(t, class, nil, 0, &n)
	if n == 0 {
		return nil, errors.New("Windows says no size")
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&make([]uint64, (n+7)/8)[0])), n)
	return b, windows.GetTokenInformation(t, class, &b[0], n, &n)
}

func factsOf(t windows.Token) (f tokenFacts, err error) {
	u, err := t.GetTokenUser()
	if err != nil {
		return f, err
	}
	f.user = u.User.Sid.String()
	g, err := t.GetTokenGroups()
	if err != nil {
		return f, err
	}
	for _, x := range g.AllGroups() {
		if x.Attributes&windows.SE_GROUP_ENABLED != 0 && x.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 && powerful(x.Sid.String()) {
			f.groups = append(f.groups, x.Sid.String())
		}
	}
	b, err := tokenInfo(t, windows.TokenIntegrityLevel)
	if err != nil {
		return f, fmt.Errorf("integrity: %w", err)
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid
	f.integrity = label.SubAuthority(uint32(label.SubAuthorityCount()) - 1)
	runtime.KeepAlive(b)
	if b, err = tokenInfo(t, windows.TokenOwner); err != nil {
		return f, fmt.Errorf("owner: %w", err)
	}
	f.owner = (*(**windows.SID)(unsafe.Pointer(&b[0]))).String()
	runtime.KeepAlive(b)
	if b, err = tokenInfo(t, windows.TokenMandatoryPolicy); err != nil {
		return f, fmt.Errorf("policy: %w", err)
	}
	f.policy = *(*uint32)(unsafe.Pointer(&b[0]))
	have, err := privileges(t)
	if err != nil {
		return f, err
	}
	f.privileges = names(have)
	return f, nil
}

// lowered makes the copy and reads it back. An error when it is still elevated in any way.
func lowered(src windows.Token) (windows.Token, error) {
	var full windows.Token
	if err := windows.DuplicateTokenEx(src, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &full); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer full.Close()
	g, err := full.GetTokenGroups()
	if err != nil {
		return 0, err
	}
	var deny []windows.SIDAndAttributes
	for _, x := range g.AllGroups() {
		if powerful(x.Sid.String()) {
			deny = append(deny, windows.SIDAndAttributes{Sid: x.Sid})
		}
	}
	var dp uintptr
	if len(deny) > 0 {
		dp = uintptr(unsafe.Pointer(&deny[0]))
	}
	var t windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(full), disableMaxPrivilege, uintptr(len(deny)), dp, 0, 0, 0, 0, uintptr(unsafe.Pointer(&t)))
	runtime.KeepAlive(deny)
	runtime.KeepAlive(g)
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	if err := lower(t); err != nil {
		t.Close()
		return 0, err
	}
	f, err := factsOf(t)
	if err == nil && (f.elevated() || f.owner != f.user || f.policy&noWriteUp == 0 || strings.Join(f.privileges, " ") != onlyPrivilege) {
		err = fmt.Errorf("the copy is still not low: %v", f)
	}
	if err != nil {
		t.Close()
		return 0, err
	}
	return t, nil
}

func lower(t windows.Token) error {
	u, err := t.GetTokenUser()
	if err != nil {
		return err
	}
	set := func(what string, class uint32, p unsafe.Pointer, n uintptr) error {
		if err := windows.SetTokenInformation(t, class, (*byte)(p), uint32(n)); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	owner := struct{ sid *windows.SID }{u.User.Sid}
	if err := set("owner", windows.TokenOwner, unsafe.Pointer(&owner), unsafe.Sizeof(owner)); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	dacl := struct{ acl *windows.ACL }{acl}
	if err := set("default access", windows.TokenDefaultDacl, unsafe.Pointer(&dacl), unsafe.Sizeof(dacl)); err != nil {
		return err
	}
	runtime.KeepAlive(sd)
	policy := uint32(noWriteUp)
	if err := set("policy", windows.TokenMandatoryPolicy, unsafe.Pointer(&policy), 4); err != nil {
		return err
	}
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		return err
	}
	ml := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	return set("integrity", windows.TokenIntegrityLevel, unsafe.Pointer(&ml), uintptr(ml.Size()))
}
