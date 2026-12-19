// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"strings"
	"testing"
)

// The install folder is not a child of the agent's root, which the
// agent's sweep renames aside.
func TestTheInstallFolderIsOutsideTheAgentRoot(t *testing.T) {
	const agentRoot = `C:\Program Files\ProxyLink`
	if InsideDir(InstallDir, agentRoot) {
		t.Fatalf("%s is inside the agent's swept root %s", InstallDir, agentRoot)
	}
	if !InsideDir(InstallDir, `C:\Program Files`) {
		t.Fatalf("%s must be in Program Files (only administrators write there)", InstallDir)
	}
	if !InsideDir(LegacyInstallDir, agentRoot) {
		t.Fatal("the legacy folder is the one inside the root")
	}
}

func TestInsideDir(t *testing.T) {
	for _, c := range []struct {
		p, d string
		in   bool
	}{
		{`C:\Program Files\ProxyLink Stream\streamer.exe`, InstallDir, true},
		{`c:\program files\proxylink stream\STREAMER.EXE`, InstallDir, true},
		{`C:/Program Files/ProxyLink Stream/streamer.exe`, InstallDir, true},
		{`C:\Program Files\ProxyLink Stream`, InstallDir + `\`, true},
		{`C:\Program Files\ProxyLink Streamer\streamer.exe`, InstallDir, false},
		{`C:\Program Files\ProxyLink\stream\streamer.exe`, InstallDir, false},
		{`C:\Users\Public\streamer.exe`, InstallDir, false},
	} {
		if got := InsideDir(c.p, c.d); got != c.in {
			t.Errorf("InsideDir(%q, %q) = %v", c.p, c.d, got)
		}
	}
}

// Uninstall refuses to run from the installed copy and says what to do.
func TestUninstallRefusesToRunFromTheInstalledCopy(t *testing.T) {
	for _, exe := range []string{InstallDir + `\streamer.exe`, LegacyInstallDir + `\streamer.exe`} {
		err := RefuseRunFrom(exe)
		if err == nil || !strings.Contains(err.Error(), "Copy streamer.exe elsewhere") {
			t.Errorf("%s: %v", exe, err)
		}
	}
	if err := RefuseRunFrom(`C:\Users\Public\streamer.exe`); err != nil {
		t.Errorf("a copy elsewhere was refused: %v", err)
	}
}

// CLEAN only when everything read back is absent; anything else is
// named, with a non-zero code.
func TestVerdict(t *testing.T) {
	all := []Check{{"service", "absent", false}, {InstallDir, "absent", false}, {"store", "absent", false}, {"processes", "absent", false}}
	if code, s := Verdict(all); code != Clean || !strings.HasPrefix(s, "CLEAN") {
		t.Fatalf("%d %q", code, s)
	}
	held := append([]Check{}, all...)
	held[1] = Check{InstallDir, "present (streamer.exe held open)", true}
	if code, s := Verdict(held); code != AfterRestart || !strings.Contains(s, "next restart") || strings.HasPrefix(s, "CLEAN") {
		t.Fatalf("%d %q", code, s)
	}
	left := append([]Check{}, held...)
	left[3] = Check{"streamer.exe processes", "pid 4242 C:\\x\\streamer.exe", false}
	if code, s := Verdict(left); code != NotClean || !strings.Contains(s, "pid 4242") || !strings.Contains(s, "next restart") {
		t.Fatalf("%d %q", code, s)
	}
}
