// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"os"
	"strings"
	"testing"
)

// What only Windows can run is read here as text.

func windowsSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("run_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Our uninstall leaves HKLM\SOFTWARE\ProxyLink behind on purpose, and the agent's scheduled tasks are
// the support tool's to look for. The service asks the service manager and nothing else: a PC that was
// cleaned of our product must get its picture.
func TestTheServiceLooksAtNoRegistryAndNoTask(t *testing.T) {
	for _, no := range []string{"windows/registry", "RegOpenKey", `SOFTWARE\`, "TaskCache", "ProductKey", "ProductTasks"} {
		if strings.Contains(windowsSource(t), no) {
			t.Errorf("run_windows.go names %s", no)
		}
	}
}

// The lock is asked of the session the service is pinned to. Its own is session 0, which nobody locks.
func TestTheLockIsAskedOfThePinnedSession(t *testing.T) {
	if !strings.Contains(windowsSource(t), "SessionLock(session uint32) string { return capture.SessionLock(session) }") {
		t.Error("run_windows.go does not ask capture.SessionLock for the session it is given")
	}
}

// Without AcceptSessionChange Windows tells the service nothing, and only the look every 250 ms would
// see another user at the console. A run on a PC would not notice the difference.
func TestTheServiceListensForSessionChanges(t *testing.T) {
	s := windowsSource(t)
	accepts, running := strings.Index(s, "accepts := svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange\n"),
		strings.Index(s, "svc.Status{State: svc.Running, Accepts: accepts}")
	if accepts < 0 || running < accepts {
		t.Error("the service does not tell Windows that it wants session changes")
	}
	change := strings.Index(s, "case svc.SessionChange:")
	if change < 0 || !strings.Contains(s[change:min(change+120, len(s))], "case moved <- struct{}{}:") {
		t.Error("a session change does not wake the service's loop")
	}
}
