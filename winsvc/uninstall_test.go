// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/xfer"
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
	all := []Check{{What: "service", State: "absent"}, {What: InstallDir, State: "absent"}, {What: "store", State: "absent"}, {What: "processes", State: "absent"}}
	if code, s := Verdict(all); code != Clean || !strings.HasPrefix(s, "CLEAN") {
		t.Fatalf("%d %q", code, s)
	}
	held := append([]Check{}, all...)
	held[1] = Check{What: InstallDir, State: "present (streamer.exe held open)", Reboot: true}
	if code, s := Verdict(held); code != AfterRestart || !strings.Contains(s, "next restart") || strings.HasPrefix(s, "CLEAN") {
		t.Fatalf("%d %q", code, s)
	}
	left := append([]Check{}, held...)
	left[3] = Check{What: "streamer.exe processes", State: "pid 4242 C:\\x\\streamer.exe"}
	if code, s := Verdict(left); code != NotClean || !strings.Contains(s, "pid 4242") || !strings.Contains(s, "next restart") {
		t.Fatalf("%d %q", code, s)
	}
}

// The uninstall counts the processes of its own folder, and no other program's with the same file name: a support session may
// run beside it. What it cannot tell counts.
func TestTheUninstallCountsOnlyItsOwnProcesses(t *testing.T) {
	const self = 77
	for _, c := range []struct {
		what   string
		p      proc
		counts bool
	}{
		{"the service or its worker", proc{10, InstallDir + `\streamer.exe`}, true},
		{"the same, in other letters", proc{11, `c:\PROGRAM FILES\proxylink stream\Streamer.exe`}, true},
		{"a support session's", proc{12, `C:\Program Files\ProxyLink Support\stream\streamer.exe`}, false},
		{"a copy somewhere else", proc{13, `C:\Users\Public\streamer.exe`}, false},
		{"a folder whose name only begins like ours", proc{14, InstallDir + `er\streamer.exe`}, false},
		{"its path cannot be read", proc{15, ""}, true},
		{"no process list", proc{noList, "the process list could not be read: no"}, true},
		{"this uninstall", proc{self, `C:\Users\Public\streamer.exe`}, false},
		{"this uninstall, its path not read", proc{self, ""}, false},
	} {
		if got := len(runningFrom(InstallDir, []proc{c.p}, self)) == 1; got != c.counts {
			t.Errorf("%s: counts = %v", c.what, got)
		}
	}
	all := []proc{{12, `C:\Program Files\ProxyLink Support\stream\streamer.exe`}, {10, InstallDir + `\streamer.exe`}}
	if got := runningFrom(InstallDir, all, self); len(got) != 1 || got[0].pid != 10 {
		t.Errorf("of two, one of them ours: %v", got)
	}
}

// What was pasted: gone is clean, there or not looked at is not, and each says which. A clipboard nobody could look at spoils
// the verdict only where pastes were still lying about: elsewhere every PC would be not clean.
func TestTheVerdictOnWhatWasPasted(t *testing.T) {
	gone, was := xfer.Left{Path: `C:\Users\anna`}, xfer.Left{Path: `C:\Users\anna`, Was: true}
	seen, unseen := map[uint32]xfer.Result{1: xfer.OK, 3: xfer.Busy}, map[uint32]xfer.Result{1: xfer.HelperFailed}
	for _, c := range []struct {
		what    string
		left    []xfer.Left
		listErr error
		clips   map[uint32]xfer.Result
		code    int
		files   string
		clip    string
	}{
		{"nothing was ever pasted", []xfer.Left{gone}, nil, seen, Clean, "absent", "absent"},
		{"nobody is signed in", []xfer.Left{gone, was}, nil, nil, Clean, "absent", "absent"},
		{"U1: the helper cannot start, nothing pasted", []xfer.Left{gone}, nil, unseen, Clean, "absent", "could not be looked at"},
		{"the helper cannot start, and there were pastes", []xfer.Left{gone, was}, nil, unseen, NotClean, "absent", "could not be looked at"},
		{"U2: somebody's files stay", []xfer.Left{gone, {Path: `D:\boris`, Was: true, Why: xfer.ErrInUse}}, nil, seen, NotClean, `present: a program has them open, in D:\boris`, "absent"},
		{"behind a link", []xfer.Left{{Path: `D:\boris`, Was: true, Why: xfer.ErrLeftBehindLink}}, nil, seen, NotClean, "present: behind a link", "absent"},
		{"a profile that does not open", []xfer.Left{{Path: `D:\boris`, Why: xfer.ErrDenied}}, nil, seen, NotClean, `could not be looked at: D:\boris`, "absent"},
		{"no list of the users", nil, errDenied, seen, NotClean, "could not be looked at: the list", "absent"},
	} {
		ks := pastesChecks(c.left, c.listErr, c.clips)
		code, line := Verdict(append([]Check{{What: "service", State: "absent"}}, ks...))
		if code != c.code || !strings.HasPrefix(ks[0].State, c.files) || !strings.HasPrefix(ks[1].State, c.clip) {
			t.Errorf("%s: %d %s, %+v", c.what, code, line, ks)
		}
	}
}

// Every profile is asked, a file that a program lets go of in time is gone, and one that hangs does not hold the uninstall.
func TestEveryProfileIsAskedInTime(t *testing.T) {
	var held, asked atomic.Int32
	hang := make(chan struct{})
	defer close(hang)
	left := eraseAll([]string{"a", "held", "hangs", "stays"}, 700*time.Millisecond, 1500*time.Millisecond, func(p string) xfer.Left {
		asked.Add(1)
		switch {
		case p == "hangs":
			<-hang
		case p == "stays", p == "held" && held.Add(1) < 3:
			return xfer.Left{Path: p, Was: true, Why: xfer.ErrInUse}
		}
		return xfer.Left{Path: p}
	})
	if left[0].Why != nil || left[1].Why != nil || !left[1].Was || left[2].Why == nil || left[3].Why != xfer.ErrInUse {
		t.Errorf("%+v", left)
	}
}

// fakeService: what Windows keeps of a service's recovery.
type fakeService struct {
	after   []time.Duration
	reset   uint32
	onStops bool
	err     error
	writes  int
}

func (f *fakeService) Restarts() ([]time.Duration, uint32, bool, error) {
	return f.after, f.reset, f.onStops, f.err
}
func (f *fakeService) SetRestarts(a []time.Duration, r uint32) error {
	f.after, f.reset, f.writes, f.err = a, r, f.writes+1, nil
	return nil
}
func (f *fakeService) SetRecoveryActionsOnNonCrashFailures(v bool) error {
	f.onStops, f.writes = v, f.writes+1
	return nil
}

// Windows starts the service again after a crash, on a PC of any age, and not after a stop or a giving up.
func TestTheServiceComesBackAfterACrash(t *testing.T) {
	for _, f := range []*fakeService{{}, {err: errDenied}, {after: recoverAfter, reset: recoverReset, onStops: true}, {after: []time.Duration{time.Second}, reset: 5}} {
		if err := setRecovery(f); err != nil || len(f.after) != 3 || f.after[0] != time.Minute || f.reset != recoverReset || f.onStops {
			t.Errorf("%v, %+v", err, f)
		}
		n := f.writes
		if err := setRecovery(f); err != nil || f.writes != n {
			t.Errorf("written again: %+v", f)
		}
	}
}
