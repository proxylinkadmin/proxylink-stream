// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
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

// proc is a process whose image is named streamer.exe.
type proc struct {
	pid  uint32
	path string // "" when it cannot be read
}

// noList is the pid of the one entry that stands for a process list Windows did not give; its path says why.
const noList = 0

// runningFrom: which of ps count as running from dir, without self. Another program of ours has the same file name: that of a
// support session runs from a folder of its own, beside this one, and says nothing about this uninstall. What cannot be told
// counts: a path that cannot be read, and a list that Windows did not give.
func runningFrom(dir string, ps []proc, self uint32) []proc {
	var out []proc
	for _, p := range ps {
		if p.pid != self && (p.pid == noList || p.path == "" || InsideDir(p.path, dir)) {
			out = append(out, p)
		}
	}
	return out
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
	Note   bool   // said, and not judged: nobody can look at it now
}

// pastesChecks: what was pasted on this PC and is there after the uninstall's last look (UninstallPastes). left: every
// profile of Windows' list, or listErr. clips: what the look as each signed-in user said about their clipboard.
//
// "Present" and "could not be looked at" are two answers. For the files both spoil the verdict. A clipboard nobody could look
// at does so only when pastes were still lying on this PC: else every PC on which our helper cannot start would be called
// not clean, also one where nobody ever pasted.
func pastesChecks(left []xfer.Left, listErr error, clips map[uint32]xfer.Result) []Check {
	files := Check{What: "pasted files", State: "absent"}
	var words []string
	was := false
	for _, l := range left {
		was = was || l.Was
		switch {
		case l.Why == nil:
		case errors.Is(l.Why, xfer.ErrInUse):
			words = append(words, "present: a program has them open, in "+l.Path)
		case l.Was:
			words = append(words, fmt.Sprintf("present: %v, in %s", l.Why, l.Path))
		default:
			words = append(words, fmt.Sprintf("could not be looked at: %s (%v)", l.Path, l.Why))
		}
	}
	if listErr != nil {
		words = append(words, fmt.Sprintf("could not be looked at: the list of this PC's users (%v)", listErr))
	}
	if len(words) > 0 {
		files.State = strings.Join(words, "; ")
	}
	clip := Check{What: "pasted things on the clipboard", State: "absent"}
	for _, r := range clips {
		if !xfer.ClipboardSeen(r) {
			clip.State = fmt.Sprintf("could not be looked at (%s). Whatever is there goes when that user copies something else or signs out", r)
			clip.Note = !was
		}
	}
	return []Check{files, clip}
}

// eraseAll: erase for every profile; one whose file a program has open again, until wait is over. After most, what has not
// answered is said to be so: a folder of a user's can keep whoever opens it waiting.
func eraseAll(profiles []string, wait, most time.Duration, erase func(string) xfer.Left) []xfer.Left {
	type one struct {
		i int
		l xfer.Left
	}
	left, words := make([]xfer.Left, len(profiles)), make(chan one, len(profiles))
	end, late := time.Now().Add(wait), time.After(most)
	for i, p := range profiles {
		left[i] = xfer.Left{Path: p, Why: errors.New("no answer in time")}
		go func() {
			l := erase(p)
			for errors.Is(l.Why, xfer.ErrInUse) && time.Now().Before(end) {
				time.Sleep(200 * time.Millisecond)
				l = erase(p)
				l.Was = true
			}
			words <- one{i, l}
		}()
	}
	for range profiles {
		select {
		case w := <-words:
			left[w.i] = w.l
		case <-late:
			return left
		}
	}
	return left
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
		case c.State == "absent", c.Note:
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
