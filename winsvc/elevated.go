// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"fmt"
	"slices"
	"strings"
)

// What makes a person's token an elevated one (lowtoken_windows.go). It is decided on text, without Windows, so
// that a test holds it.

const (
	mediumRID     = 0x2000
	highRID       = 0x3000
	onlyPrivilege = "SeChangeNotifyPrivilege" // everybody has it
	noWriteUp     = 0x1                       // TOKEN_MANDATORY_POLICY_NO_WRITE_UP
)

// powerful: the groups of S-1-5-32, of S-1-5 and of a domain that Windows itself takes away from an
// administrator's plain token, and Hyper-V's administrators.
func powerful(sid string) bool {
	if sid == "S-1-5-114" { // a local account that is an administrator
		return true
	}
	if rid, ok := strings.CutPrefix(sid, "S-1-5-32-"); ok {
		switch rid {
		case "544", "547", "548", "549", "550", "551", "552", "554", "556", "569", "578":
			return true
		}
		return false
	}
	if strings.HasPrefix(sid, "S-1-5-21-") {
		switch sid[strings.LastIndexByte(sid, '-')+1:] {
		case "498", "512", "516", "517", "518", "519", "520", "521", "526", "527", "553":
			return true
		}
	}
	return false
}

// strong: the privileges that open what the person's own rights do not. A policy can give one to a person who is
// in no powerful group. A held one counts also while it is switched off, and so does one Windows has no name for.
var strong = []string{"SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege",
	"SeLoadDriverPrivilege", "SeTcbPrivilege", "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeRelabelPrivilege"}

type tokenFacts struct {
	user, owner string
	integrity   uint32
	policy      uint32
	groups      []string // powerful ones that count
	privileges  []string // held, switched on or not
}

func (f tokenFacts) String() string {
	return fmt.Sprintf("integrity=%#x powerful_groups=[%s] privileges=[%s] owner_is_user=%v no_write_up=%v",
		f.integrity, strings.Join(f.groups, " "), strings.Join(f.privileges, " "), f.owner == f.user, f.policy&noWriteUp != 0)
}

// elevated: above Medium, or a powerful group counts, or a strong privilege is held.
func (f tokenFacts) elevated() bool {
	return f.integrity > mediumRID+0xfff || len(f.groups) > 0 || slices.ContainsFunc(f.privileges, func(p string) bool {
		return slices.Contains(strong, p) || !strings.HasPrefix(p, "Se")
	})
}

func (f tokenFacts) hasAdmins() bool { return slices.Contains(f.groups, "S-1-5-32-544") }

// onlyFull: nil when these are that person's administrator's rights and no privilege.
func (f tokenFacts) onlyFull(who string) error {
	if f.user != who || who == "" || !f.hasAdmins() || f.integrity < highRID || strings.Join(f.privileges, " ") != onlyPrivilege {
		return fmt.Errorf("these are not the person's full rights alone: %v", f)
	}
	return nil
}

// ownEnv: Windows' own variables with the folders of the person whose profile is home, and no others of theirs.
func ownEnv(windows []string, home string) []string {
	theirs := map[string]string{"USERPROFILE": home, "APPDATA": home + `\AppData\Roaming`, "LOCALAPPDATA": home + `\AppData\Local`,
		"TEMP": home + `\AppData\Local\Temp`, "TMP": home + `\AppData\Local\Temp`}
	var out []string
	for _, e := range windows {
		name, _, _ := strings.Cut(strings.TrimPrefix(e, "="), "=")
		if _, is := theirs[strings.ToUpper(name)]; !is && !strings.EqualFold(name, "USERNAME") {
			out = append(out, e)
		}
	}
	for k, v := range theirs {
		out = append(out, k+"="+v)
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToUpper(a), strings.ToUpper(b)) }) // as Windows wants a block
	return out
}
