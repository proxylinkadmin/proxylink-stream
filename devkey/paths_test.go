// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package devkey

import (
	"strings"
	"testing"
)

const (
	sidUsers = "S-1-5-32-545"
	sidAuth  = "S-1-5-11"
	sidUser  = "S-1-5-21-1-2-3-1001"
)

// C:\Program Files on a stock Windows (icacls, Server 2022): owner
// TrustedInstaller; TrustedInstaller full; SYSTEM and Administrators modify
// and full on children; Users and ALL APPLICATION PACKAGES read and execute;
// CREATOR OWNER GenericAll inherit-only.
func stockProgramFiles() []ACE {
	return []ACE{
		{Type: 0, Mask: 0x1301bf, SID: sidTrustedInst},
		{Type: 0, Flags: 0x0b, Mask: 0x10000000, SID: sidTrustedInst},
		{Type: 0, Mask: 0x1301bf, SID: sidSystem},
		{Type: 0, Flags: 0x0b, Mask: 0x10000000, SID: sidSystem},
		{Type: 0, Mask: 0x1301bf, SID: sidAdmins},
		{Type: 0, Flags: 0x0b, Mask: 0x10000000, SID: sidAdmins},
		{Type: 0, Mask: 0x1200a9, SID: sidUsers},
		{Type: 0, Flags: 0x0b, Mask: 0xa0000000, SID: sidUsers},
		{Type: 0, Flags: 0x0b, Mask: 0x10000000, SID: sidCreatorOwner},
		{Type: 0, Mask: 0x1200a9, SID: "S-1-15-2-1"},
		{Type: 0, Flags: 0x0b, Mask: 0xa0000000, SID: "S-1-15-2-1"},
	}
}

func TestParentClosedStockProgramFiles(t *testing.T) {
	if err := ParentClosed(`C:\Program Files`, sidTrustedInst, stockProgramFiles(), true); err != nil {
		t.Fatal(err)
	}
}

func TestParentClosedRefusals(t *testing.T) {
	cases := map[string]struct {
		owner string
		aces  []ACE
		dacl  bool
		want  string
	}{
		"user owner":           {sidUser, stockProgramFiles(), true, "owned by"},
		"null dacl":            {sidAdmins, nil, false, "no access list"},
		"users create folders": {sidAdmins, append(stockProgramFiles(), ACE{Type: 0, Mask: 0x4, SID: sidUsers}), true, "create or change"},
		"auth users modify":    {sidAdmins, append(stockProgramFiles(), ACE{Type: 0, Mask: 0x1301bf, SID: sidAuth}), true, "create or change"},
		"generic all user":     {sidAdmins, []ACE{{Type: 0, Mask: 0x10000000, SID: sidUser}}, true, "create or change"},
		"write dac":            {sidAdmins, []ACE{{Type: 0, Mask: 0x40000, SID: sidUsers}}, true, "create or change"},
		// CREATOR OWNER applies to the folder itself when it is NOT inherit-only.
		"creator owner direct": {sidAdmins, []ACE{{Type: 0, Mask: 0x10000000, SID: sidCreatorOwner}}, true, "create or change"},
		"unknown ace type":     {sidAdmins, []ACE{{Type: 5, Mask: 0x1, SID: ""}}, true, "type 5"},
	}
	for name, c := range cases {
		err := ParentClosed("X", c.owner, c.aces, c.dacl)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParentClosedIgnoresDenyAndTrusted(t *testing.T) {
	aces := []ACE{
		{Type: 1, Mask: 0x1f01ff, SID: sidUsers}, // a deny entry never opens anything
		{Type: 0, Mask: 0x1f01ff, SID: sidSystem},
		{Type: 0, Mask: 0x1200a9, SID: sidUsers},
	}
	if err := ParentClosed("X", sidSystem, aces, true); err != nil {
		t.Fatal(err)
	}
}

func TestIsRoot(t *testing.T) {
	for _, p := range []string{Root, `c:\program files\proxylink stream\`, `C:/Program Files/ProxyLink Stream`} {
		if !IsRoot(p) {
			t.Errorf("%q", p)
		}
	}
	for _, p := range []string{`C:\Program Files\ProxyLink`, `C:\ProgramData\ProxyLink`, DefaultDir} {
		if IsRoot(p) {
			t.Errorf("%q", p)
		}
	}
}
