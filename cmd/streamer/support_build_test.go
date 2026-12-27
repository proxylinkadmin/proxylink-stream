// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func goRun(t *testing.T, env []string, args ...string) string {
	t.Helper()
	c := exec.Command("go", args...)
	c.Env = append(os.Environ(), append([]string{"GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0"}, env...)...)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// The support build knows its own verbs and refuses every other, and makes no file doing so.
func TestSupportBuildRefusesAManagedPCsVerbs(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "support")
	goRun(t, nil, "build", "-tags", "support input", "-o", bin, ".")
	for _, verb := range []string{"install", "uninstall", "service", "options", "run", "status", "files", "files-action", "files-recycle", "files-recycle C:\\a.txt 1", "clipboard", "encoder-probe", "x", "support-service now", "worker"} {
		c := exec.Command(bin, strings.Fields(verb)...)
		c.Dir = t.TempDir()
		out, _ := c.CombinedOutput()
		if c.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "PROXYLINK SUPPORT BUILD") {
			t.Errorf("%s: exit %d: %s", verb, c.ProcessState.ExitCode(), out)
		}
		if left, _ := os.ReadDir(c.Dir); len(left) != 0 {
			t.Errorf("%s left %v", verb, left)
		}
	}
	c := exec.Command("go", "vet", "-tags", "support", ".")
	c.Env = append(os.Environ(), "GOPROXY=off", "GOTOOLCHAIN=local")
	if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "a_support_build_needs_the_input_tag_too") {
		t.Errorf("a support build without input can be made: %s", out)
	}
}

// What the linker left in the two Windows programs. The support build holds none of a managed PC's
// install, service, store, update or clipboard code, and nothing that opens, renames or deletes a file for
// Files. It is NOT free of Files code: the worker's relay is in it (xfer.(*Worker).act, xfer.(*Client).act),
// switched off, because setSupport sets Files to nil and the support service has no files pipe. The managed build cannot BE a support
// session: it has no support service, no verb for one and no marker. It is not free of support code: the
// grant's parser (package plss) and the support branches of the streamer and svcpipe packages are in it
// and are never entered, because only the support service sets Support.
func TestWhatEachWindowsBuildHolds(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two Windows programs")
	}
	const m = "github.com/proxylinkadmin/proxylink-stream/"
	symbols := func(tags string) (string, []byte) {
		bin := filepath.Join(t.TempDir(), "x.exe")
		goRun(t, []string{"GOOS=windows", "GOARCH=amd64"}, "build", "-tags", tags, "-o", bin, ".")
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return goRun(t, nil, "tool", "nm", bin), b
	}
	managedOnly := []string{" main.install\n", " main.installProduct\n", " main.uninstall\n", " main.options\n", " main.agent\n", " main.enrol\n",
		m + "winsvc.Install\n", m + "winsvc.InstallInPlace\n", m + "winsvc.Uninstall\n", m + "winsvc.(*handler).Execute\n", m + "winsvc.(*platform).StartHelper\n",
		m + "devkey.PrepareRoot\n", m + "devkey.Store.DeviceKey\n", m + "xfer.ServeHelper\n", m + "xfer.(*Service).Serve\n", m + "svcpipe.ServeHelper\n",
		m + "inject.ClipGet\n", m + "pcenrol.Line\n",
		// files: a rename, a delete, the shell's Recycle Bin
		m + "xfer.ServeAction\n", m + "xfer.RecycleCaller\n", m + "xfer.WinFS.Recycle\n", m + "winproc.StartOwn\n", m + "winsvc.(*platform).StartFilesActor\n"}
	inBoth := []string{m + "xfer.(*Worker).act\n", m + "xfer.(*Client).act\n", // the relay, see above
		m + "plss.Verify\n", m + "svcpipe.(*Server).noticeSupport\n",
		// No black picture for the screen, managed or support: the display is woken, GDI is asked.
		// awake.hold is in them only because cmd/streamer gives it to screen.Open; what screen and capture
		// do with it and with a black picture is tested in those packages.
		m + "awake.hold\n", m + "inject.Nudge\n", m + "capture.(*paths).notOnlyBlack\n"}
	supportOnly := []string{" main.supportWorker\n", m + "supportsvc.Run\n", m + "supportsvc.(*handler).Execute\n", m + "winsvc.(*SupportHost).StartWorker\n"}
	sup, supBytes := symbols("support input")
	man, manBytes := symbols("input")
	for _, s := range managedOnly {
		if strings.Contains(sup, s) {
			t.Errorf("the support build holds %s", s)
		}
		if !strings.Contains(man, s) {
			t.Errorf("the managed build does not hold %s: this test looks for the wrong name", s)
		}
	}
	for _, s := range supportOnly {
		if strings.Contains(man, s) {
			t.Errorf("the managed build holds %s", s)
		}
		if !strings.Contains(sup, s) {
			t.Errorf("the support build does not hold %s", s)
		}
	}
	for _, s := range inBoth {
		if !strings.Contains(man, s) || !strings.Contains(sup, s) {
			t.Errorf("%s is not in both builds: say it anew above", s)
		}
	}
	const marker = "PROXYLINK SUPPORT BUILD"
	if !strings.Contains(string(supBytes), marker) || strings.Contains(string(manBytes), marker) {
		t.Error("the marker is not in the support build alone")
	}
}

// The support worker, like the managed one, checks its token before it does anything else, and takes
// who it is from the pipe only.
func TestSupportWorkerInSource(t *testing.T) {
	b, err := os.ReadFile("support.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	s = s[strings.Index(s, "func supportWorker("):]
	tok, id, ag := strings.Index(s, "winsvc.WorkerTokenCheck("), strings.Index(s, "svc.SupportIdentity()"), strings.Index(s, "runAgent(")
	if tok < 0 || id < tok || ag < id {
		t.Fatal("the order: token, identity, agent")
	}
	for _, no := range []string{"files-in", "defaultStore", "ReadFile", "os.Getenv"} {
		if strings.Contains(string(b), no) {
			t.Errorf("support.go names %s", no)
		}
	}
}
