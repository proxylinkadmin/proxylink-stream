// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
)

// The keep list is pinned: a privilege added to it is a reviewed change
// (privs.go says why each one is there).
func TestWorkerKeepIsPinned(t *testing.T) {
	if !reflect.DeepEqual(WorkerKeep, []string{"SeChangeNotifyPrivilege"}) {
		t.Fatalf("WorkerKeep changed: %v", WorkerKeep)
	}
}

// LocalSystem's privileges (Windows Server 2022, `whoami /priv` as SYSTEM):
// every one but SeChangeNotify must go.
func TestExtraPrivilegesOfLocalSystem(t *testing.T) {
	system := []string{
		"SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege", "SeIncreaseQuotaPrivilege",
		"SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege",
		"SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege",
		"SeIncreaseBasePriorityPrivilege", "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege",
		"SeBackupPrivilege", "SeRestorePrivilege", "SeShutdownPrivilege", "SeDebugPrivilege",
		"SeAuditPrivilege", "SeSystemEnvironmentPrivilege", "SeChangeNotifyPrivilege",
		"SeUndockPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege",
		"SeCreateGlobalPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege",
		"SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege",
	}
	extra := ExtraPrivileges(system)
	if len(extra) != len(system)-1 {
		t.Fatalf("%d of %d removed", len(extra), len(system))
	}
	for _, p := range extra {
		if p == "SeChangeNotifyPrivilege" {
			t.Fatal("SeChangeNotify must stay")
		}
	}
	if len(ExtraPrivileges([]string{"SeChangeNotifyPrivilege"})) != 0 {
		t.Fatal("the kept one is not extra")
	}
}

func TestDropAllButKeepsOrder(t *testing.T) {
	got := dropAllBut([]int{5, 1, 4, 2, 3}, []int{4, 1})
	if !reflect.DeepEqual(got, []int{5, 2, 3}) {
		t.Fatalf("%v", got)
	}
}

// The service must build the worker's token through restrictedWorkerToken,
// and the worker must check its own token before anything else (source
// tripwire: the Windows code cannot run here).
func TestWorkerTokenIsRestrictedInSource(t *testing.T) {
	b, err := os.ReadFile("winsvc_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "func startWorkerOn(")
	if i < 0 {
		t.Fatal("startWorkerOn not found")
	}
	body := s[i:]
	r := strings.Index(body, "restrictedWorkerToken(dup)")
	sp := strings.Index(body, "spawnOn(desktop, rt,")
	if r < 0 || sp < 0 || sp < r {
		t.Fatal("the worker must be spawned with the restricted token")
	}
	if strings.Contains(body, "spawnOn(desktop, dup,") || strings.Contains(body, "spawnOn(desktop, tok,") || strings.Contains(body, "spawn(") {
		t.Fatal("the worker is spawned with an unrestricted token")
	}
	m, err := os.ReadFile("../cmd/streamer/main.go")
	if err != nil {
		t.Fatal(err)
	}
	ms := string(m)
	w := strings.Index(ms, `case "worker":`)
	c := strings.Index(ms[w:], "winsvc.WorkerTokenCheck(")
	a := strings.Index(ms[w:], "agent(")
	if w < 0 || c < 0 || a < 0 || c > a {
		t.Fatal("the worker must check its token before the agent runs")
	}
}

// The store is inside the install root, the install root is not in
// the agent's root, and nothing is in ProgramData any more.
func TestStoreIsInTheInstallRoot(t *testing.T) {
	if InstallDir != devkey.Root {
		t.Fatal("one root")
	}
	if !InsideDir(devkey.DefaultDir, InstallDir) || winPath(devkey.DefaultDir) == winPath(InstallDir) {
		t.Fatalf("the store %s must be a folder inside %s", devkey.DefaultDir, InstallDir)
	}
	if InsideDir(InstallDir, `C:\Program Files\ProxyLink`) {
		t.Fatal("never inside the agent's root")
	}
	if InsideDir(devkey.DefaultDir, `C:\ProgramData`) {
		t.Fatal("the store must not be in ProgramData")
	}
	if !InsideDir(devkey.LegacyDir, `C:\ProgramData\ProxyLink`) {
		t.Fatal("the legacy store is the one of earlier versions")
	}
}
