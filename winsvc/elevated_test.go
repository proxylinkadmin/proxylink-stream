// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"os"
	"strings"
	"testing"
)

func TestPowerfulGroups(t *testing.T) {
	const domain = "S-1-5-21-1111111111-2222222222-3333333333-"
	for sid, want := range map[string]bool{
		"S-1-5-32-544": true, // Administrators
		"S-1-5-32-547": true, // Power Users
		"S-1-5-32-548": true, // Account Operators
		"S-1-5-32-549": true, // Server Operators
		"S-1-5-32-550": true, // Print Operators
		"S-1-5-32-551": true, // Backup Operators
		"S-1-5-32-552": true, // Replicators
		"S-1-5-32-554": true, // Pre-Windows 2000 Compatible Access
		"S-1-5-32-556": true, // Network Configuration Operators
		"S-1-5-32-569": true, // Cryptographic Operators
		"S-1-5-32-578": true, // Hyper-V Administrators
		"S-1-5-114":    true, // a local account that is an administrator
		domain + "512": true, // Domain Admins
		domain + "518": true, // Schema Admins
		domain + "519": true, // Enterprise Admins
		domain + "553": true, // RAS and IAS Servers

		"S-1-5-32-545":  false, // Users
		"S-1-5-32-546":  false, // Guests
		"S-1-5-32-555":  false, // Remote Desktop Users
		"S-1-5-32-5440": false,
		"S-1-5-113":     false, // a local account
		"S-1-5-4":       false, // INTERACTIVE
		"S-1-1-0":       false, // Everyone
		domain + "513":  false, // Domain Users
		domain + "1001": false,
		"S-1-5-12-512":  false, // a number of a domain's group, not in a domain
		"":              false,
	} {
		if powerful(sid) != want {
			t.Errorf("%q: %v", sid, !want)
		}
	}
}

func TestElevated(t *testing.T) {
	plain := []string{"SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeUndockPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege"}
	for _, c := range []struct {
		what string
		f    tokenFacts
		want bool
	}{
		{"a standard user, an administrator's plain token", tokenFacts{integrity: 0x2000, privileges: plain}, false},
		{"Medium plus", tokenFacts{integrity: 0x2100, privileges: plain}, false},
		{"Low", tokenFacts{integrity: 0x1000}, false},
		{"High", tokenFacts{integrity: 0x3000, privileges: plain}, true},
		{"System", tokenFacts{integrity: 0x4000}, true},
		{"Medium, and Administrators counts", tokenFacts{integrity: 0x2000, groups: []string{"S-1-5-32-544"}}, true},
		{"a privilege without a name", tokenFacts{integrity: 0x2000, privileges: []string{"luid:0:99"}}, true},
	} {
		if c.f.elevated() != c.want {
			t.Errorf("%s: %v", c.what, !c.want)
		}
	}
	for _, p := range []string{"SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege",
		"SeLoadDriverPrivilege", "SeTcbPrivilege", "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeRelabelPrivilege"} {
		if !(tokenFacts{integrity: 0x2000, privileges: append([]string{p}, plain...)}).elevated() {
			t.Errorf("a person who holds %s has a plain token", p)
		}
	}
}

// The list of a logon's drive letters keeps its rights: a killed service could not put them back. Package xfer
// asks the letter itself.
func TestNothingHereNamesTheListOfDriveLetters(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "Dos"+"Devices") {
			t.Errorf("%s names it", e.Name())
		}
	}
}

func TestOnlyTheAdministratorsGroupIsAdded(t *testing.T) {
	good := tokenFacts{user: "S-1", integrity: 0x3000, groups: []string{"S-1-5-114", "S-1-5-32-544"}, privileges: []string{onlyPrivilege}}
	if err := good.onlyFull("S-1"); err != nil {
		t.Error(err)
	}
	for what, change := range map[string]func(*tokenFacts){
		"somebody else": func(f *tokenFacts) { f.user = "S-2" }, "nobody": func(f *tokenFacts) { f.user = "" }, "no administrator": func(f *tokenFacts) { f.groups = nil },
		"plain": func(f *tokenFacts) { f.integrity = mediumRID }, "backup": func(f *tokenFacts) { f.privileges = append(f.privileges, "SeBackupPrivilege") },
		"no privilege at all": func(f *tokenFacts) { f.privileges = nil },
	} {
		f := good
		change(&f)
		if f.onlyFull("S-1") == nil {
			t.Errorf("%s is taken", what)
		}
	}
	if (tokenFacts{integrity: 0x3000, groups: good.groups, privileges: good.privileges}).onlyFull("") == nil {
		t.Error("a token of nobody for nobody")
	}
}

func TestTheEnvironmentIsWindowsOwn(t *testing.T) {
	got := strings.Join(ownEnv([]string{`SystemRoot=C:\Windows`, `Path=C:\Windows\system32`, `TEMP=C:\Windows\TEMP`, `USERPROFILE=C:\Users\Default`, `USERNAME=SYSTEM`}, `C:\Users\anna`), "|")
	const want = `APPDATA=C:\Users\anna\AppData\Roaming|LOCALAPPDATA=C:\Users\anna\AppData\Local|Path=C:\Windows\system32|SystemRoot=C:\Windows|TEMP=C:\Users\anna\AppData\Local\Temp|TMP=C:\Users\anna\AppData\Local\Temp|USERPROFILE=C:\Users\anna`
	if got != want {
		t.Errorf("%s", got)
	}
}

// The clipboard helper is the person's plain one, always; only an action that was denied and the files process get more.
func TestTheClipboardStaysLowered(t *testing.T) {
	b, err := os.ReadFile("supportclip_windows.go")
	if err != nil || !strings.Contains(string(b), "p.h.clip.start(p.sid, (*platform).StartHelper, nil)") {
		t.Error("the clipboard helper is started another way", err)
	}
	b, _ = os.ReadFile("fulltoken_windows.go")
	if !strings.Contains(string(b), `if !f.wide || f.what != "files" {
		return nil`) {
		t.Error("full rights are not for files alone")
	}
}
