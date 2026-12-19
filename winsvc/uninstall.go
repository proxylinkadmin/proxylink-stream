// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"fmt"
	"strings"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
)

// The folders, as constants on every platform so the pure checks below can
// be tested here. Only the Windows build acts on them.
const (
	// InstallDir is OUTSIDE `C:\Program Files\ProxyLink`. That
	// folder is the root of the ProxyLink agent: the agent's deploy and
	// config update sweep it and rename aside every child
	// folder that is not "ours and protected" by the agent's own test.
	// `stream\` there would have been
	// moved aside while the service was stopped, leaving the service on a
	// missing exe and our exe on the disk under another name. A sibling in
	// Program Files is never looked at by that sweep, and only an
	// administrator can create a folder in Program Files.
	// The store lives inside it too (devkey.DefaultDir).
	InstallDir = devkey.Root
	// LegacyInstallDir: where earlier test versions installed it. Uninstall never deletes
	// it (the agent's sweep may have renamed or claimed it): it only reports
	// it when present.
	LegacyInstallDir = `C:\Program Files\ProxyLink\stream`
	ExeName          = "streamer.exe"
)

// winPath: a Windows path folded for comparison (case, separators, a
// trailing separator). Windows paths are compared without case.
func winPath(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	for len(p) > 3 && strings.HasSuffix(p, `\`) {
		p = p[:len(p)-1]
	}
	return p
}

// InsideDir: is path the folder dir itself or anything under it?
func InsideDir(path, dir string) bool {
	p, d := winPath(path), winPath(dir)
	return p == d || strings.HasPrefix(p, d+`\`)
}

// RefuseRunFrom: uninstall must not run from the copy it deletes: that copy is held open by its own process and cannot be removed.
func RefuseRunFrom(exe string) error {
	for _, d := range []string{InstallDir, LegacyInstallDir} {
		if InsideDir(exe, d) {
			return fmt.Errorf("this is the installed copy (%s). Copy streamer.exe elsewhere (for example C:\\Users\\Public) and run \"streamer.exe uninstall\" from there, as an administrator", exe)
		}
	}
	return nil
}

// Check is one thing the uninstall reads back after it ran.
type Check struct {
	What   string // "service ProxyLinkStream", a folder, "streamer.exe processes"
	State  string // "absent" when clean
	Reboot bool   // still there, and Windows will delete it at the next restart
}

// Result of the read back.
const (
	Clean        = 0 // nothing of ours is left
	NotClean     = 1 // something is left: it is named
	AfterRestart = 2 // only files Windows deletes at the next restart are left
)

// Verdict turns the read back into one line a person can trust, and the exit
// code: CLEAN only when every check says absent.
func Verdict(checks []Check) (int, string) {
	var left, reboot []string
	for _, c := range checks {
		switch {
		case c.State == "absent":
		case c.Reboot:
			reboot = append(reboot, c.What)
		default:
			left = append(left, fmt.Sprintf("%s: %s", c.What, c.State))
		}
	}
	switch {
	case len(left) > 0:
		s := "NOT CLEAN: " + strings.Join(left, "; ")
		if len(reboot) > 0 {
			s += "; and removed at the next restart: " + strings.Join(reboot, ", ")
		}
		return NotClean, s
	case len(reboot) > 0:
		return AfterRestart, "NOT CLEAN YET: still held open, removed at the next restart of Windows: " + strings.Join(reboot, ", ") +
			". Restart the PC, then run \"streamer.exe uninstall\" again to read it back"
	}
	return Clean, "CLEAN: no service, no folder, no streamer.exe process left"
}
