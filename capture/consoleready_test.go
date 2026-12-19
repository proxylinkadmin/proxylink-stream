// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"os"
	"strings"
	"testing"
)

func TestConsoleVerdict(t *testing.T) {
	const none = 0xFFFFFFFF
	for _, c := range []struct {
		name   string
		own    uint32
		ownOK  bool
		active uint32
		desk   string
		ready  bool
	}{
		{"in the console session, in use", 2, true, 2, "Default", true},
		{"in the console session, locked", 2, true, 2, "Winlogon", true},
		{"own session not readable", 0, false, 0, "Default", false},
		{"no console session", 2, true, none, "Default", false},
		{"another session has the console", 1, true, 2, "Default", false},
		{"session 0 (a service) is never the console's worker", 0, true, 1, "Default", false},
		{"session 0, even if Windows ever named it the console ", 0, true, 0, "Default", false},
		{"the input desktop does not open", 2, true, 2, "", false},
	} {
		if err := consoleVerdict(c.own, c.ownOK, c.active, c.desk); (err == nil) != c.ready {
			t.Errorf("%s: %v, want ready %v", c.name, err, c.ready)
		}
	}
}

// The readiness question asks OpenInputDesktop for DESKTOP_READOBJECTS only,
// never GENERIC_ALL (the Windows file cannot run here: its source is read).
func TestConsoleReadyAsksTheLeastAccess(t *testing.T) {
	if readyDesktopAccess != 0x0001 {
		t.Fatalf("readyDesktopAccess is %#x, want DESKTOP_READOBJECTS (0x0001)", readyDesktopAccess)
	}
	b, err := os.ReadFile("consoleready_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "GENERIC_"+"ALL") || strings.Contains(s, "InputDesktop"+"Name()") ||
		strings.Count(s, "procOpenInputDesktop.Call(0, 0, readyDesktopAccess)") != 1 {
		t.Fatal("ConsoleReady opens the input desktop with something other than readyDesktopAccess")
	}
}
