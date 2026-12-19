// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package devkey

// Runs on Windows only (as an administrator).
// Nothing here runs on a Linux build machine.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func readSD(t *testing.T, p string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

// A folder of ours is born protected with exactly SYSTEM and Administrators,
// owner Administrators (or SYSTEM when the creator may not assign it).
func TestMkBornProtected(t *testing.T) {
	d := filepath.Join(t.TempDir(), "store")
	if err := mk(d, sddlFolder, true); err != nil {
		t.Fatal(err)
	}
	s := readSD(t, d).String()
	if !strings.Contains(s, "D:P") || strings.Contains(s, ";BU)") || strings.Contains(s, ";AU)") || strings.Contains(s, ";WD)") {
		t.Fatalf("not protected or a user entry: %s", s)
	}
	if !strings.HasPrefix(s, "O:BA") && !strings.HasPrefix(s, "O:SY") {
		t.Fatalf("owner: %s", s)
	}
	// existing and ours: checked and kept
	if err := mk(d, sddlFolder, true); err != nil {
		t.Fatal(err)
	}
}

func TestJunctionRefused(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	j := filepath.Join(base, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, target).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v %s", err, out)
	}
	if err := mk(j, sddlFolder, true); err == nil || !strings.Contains(err.Error(), "reparse") {
		t.Fatalf("a junction must be refused: %v", err)
	}
}

// The parents: Program Files is closed; ProgramData and Users\Public are not
// (any user may create a folder there: the hole the old store had).
func TestParentsOnThisPC(t *testing.T) {
	if err := parentClosed(filepath.Dir(Root)); err != nil {
		t.Fatalf("Program Files must be closed: %v", err)
	}
	for _, p := range []string{`C:\ProgramData`, `C:\Users\Public`} {
		if err := parentClosed(p); err == nil {
			t.Errorf("%s must NOT be closed", p)
		}
	}
}
