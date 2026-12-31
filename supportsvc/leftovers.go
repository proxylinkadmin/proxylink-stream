// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// When the tool is killed (End Task, a crash) or the power goes, nobody tidies up after it. This program is
// SYSTEM, was checked by its hash before it ran, runs from before the tool installs anything (guard.go), and
// is the first to know that the tool is gone. So it removes EVERYTHING the tool brought, by names that are
// compiled in here: the setting for Ctrl+Alt+Del, the tunnel, WireGuard, Windows' entry of the tunnel's network, the
// files, the folders and this service.
// The first and the third may be somebody else's: they go only by a note the tool wrote before it made
// them (wireguard.go, and UndoCtrlAltDel). So may a tunnel with our tunnel's name: ours is the one that runs the
// settings file of our folder. WireGuard keeps no copy of it: a tunnel saved in WireGuard's folder is a person's,
// whatever its name, and stays.
//
// Every path is under Program Files, where only administrators write. Nothing is deleted in C:\ProgramData: any user can
// make folders there, and one of those can send a delete of SYSTEM's to another file.
//
// What it cannot remove is its own file: Windows deletes no program that runs. Windows is told to delete it and the two
// folders when it starts next time, and the tool deletes them when it is opened again. Until then the file has a name of
// its own, because the next session's program must not be the one that Windows deletes.
//
// When anything else does not go, this service stays registered. Windows starts it again half a minute later, three
// times at most (the tool registered it so), and then whenever Windows itself starts.

// Leftovers is Windows for this, or a test.
type Leftovers interface {
	// UndoCtrlAltDel takes back Windows' setting when the tool's note says that it made it, and the note.
	UndoCtrlAltDel() error
	// EndTunnel asks the tool's tunnel to stop and marks it for deletion. It says whose tunnel had the name when it
	// was asked: TunnelNone, there is none; TunnelForeign, it was not touched.
	EndTunnel() (TunnelOwner, error)
	// Installing: an installer that the tool had started still runs.
	Installing(tool uint32) bool
	WireGuard() WGFacts
	// Uninstall removes the product and says whether Windows still lists it.
	Uninstall(code string) (gone bool, err error)
	ForgetWireGuard() error // the tool's note about it
	// ForgetNetwork deletes what Windows keeps about a network after its adapter is gone: its profile and how it
	// is recognised, and after a power cut the keys of the adapter itself. Only those with the name of the tool's
	// tunnel. found: there was one.
	ForgetNetwork() (found bool, err error)
	// Ours: a real folder of SYSTEM or Administrators.
	Ours(dir string) error
	Remove(path string) error
	CloseLog()
	// Say is for whoever listens to Windows' debug output: the log is one of the files that go.
	Say(line string)
	// ForgetService marks this service for deletion.
	ForgetService() error
	// Retire gives this program's own file a name that no session uses, and says which.
	Retire() (string, error)
	// AtRestart has Windows delete a file, or an empty folder, when it starts next time.
	AtRestart(path string) error
}

// TunnelOwner is whose the tunnel is that has the name of the tool's.
type TunnelOwner int

const (
	TunnelNone TunnelOwner = iota
	TunnelOurs
	TunnelForeign
)

// tunnelIsOurs: anybody can call a tunnel "plsupport". The tool's runs the settings file in the tool's folder.
func tunnelIsOurs(image string) bool {
	_, conf, found := strings.Cut(strings.ToLower(image), " /tunnelservice ")
	return found && strings.EqualFold(strings.Trim(strings.TrimSpace(conf), `"`), workFolder+`\`+tunnelConf)
}

const (
	parentFolder  = `C:\Program Files\ProxyLink Support`
	workFolder    = parentFolder + `\work`
	tunnelName    = "plsupport"
	tunnelService = "WireGuardTunnel$" + tunnelName
	tunnelConf    = tunnelName + ".conf"
	recordName    = "session.json"
	// RetiredPrefix: the own file after a clean-up. The next session's program must not have the name of one
	// that Windows is going to delete.
	RetiredPrefix = "gone-"
)

var (
	// Every file the two programs make here, but this program itself and guard.json.
	streamFiles = []string{ConfigName, PubName, PubName + ".new", SignedOutName, WorkerLog, ServiceLog}
	// The tool's. Its record is not among them: it goes last, and only when all the rest is gone.
	workFiles = []string{"streamer.download", tunnelConf, "wireguard.msi", recordName + ".new"}
)

const (
	tidyEvery   = 500 * time.Millisecond
	tunnelTries = 60   // a tunnel that is still starting refuses the first stops
	fileTries   = 10   // a security program can hold a file for a moment
	setupTries  = 1200 // ten minutes: an installer that runs is left to finish
	wgTries     = 60   // Windows installs or removes one thing at a time, and another one can be under way
	wgMost      = 10 * time.Minute
)

// tidyUp removes what a tool that is gone left. tool: its process number. stop: Windows ends, or the tool was
// opened again and does all of it itself: then nothing more is touched. The record, guard.json and the
// service stay unless everything is gone: with them the next start of Windows, or of the tool, finishes the rest.
func tidyUp(l Leftovers, tool uint32, stop <-chan struct{}, every time.Duration, logf func(string, ...any)) {
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	// again asks until the answer is yes, so many times.
	again := func(tries int, ask func() bool) bool {
		for n := tries; !stopped(); n-- {
			if ask() {
				return true
			}
			if n <= 1 {
				break
			}
			select {
			case <-stop:
			case <-time.After(every):
			}
		}
		return false
	}
	say := func(format string, a ...any) {
		logf(format, a...)
		l.Say(fmt.Sprintf(format, a...))
	}
	all := true
	must := func(what string, tries int, do func() error) {
		var err error
		if !again(tries, func() bool { err = do(); return err == nil }) {
			all = false
			if !stopped() {
				say("support: %s stays for now: %v", what, err)
			}
		}
	}
	remove := func(path string) {
		must(path, fileTries, func() error {
			if err := l.Remove(path); !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
	}

	say("support: the tool is gone and left everything behind: it is removed here")
	must("the setting for Ctrl+Alt+Del", fileTries, l.UndoCtrlAltDel)
	foreign, unsure := false, false
	must("the tunnel", tunnelTries, func() error {
		whose, err := l.EndTunnel()
		foreign, unsure = whose == TunnelForeign, whose == TunnelNone && err != nil
		if whose == TunnelOurs && err == nil {
			err = errors.New("it is ending")
		}
		return err
	})
	if foreign {
		say("support: a tunnel has the name of ours and is somebody else's: it stays")
	}
	if l.Ours(workFolder) == nil {
		remove(workFolder + `\` + tunnelConf) // the tunnel's key is in it
	}
	must("the tool's installer", setupTries, func() error {
		if l.Installing(tool) {
			return errors.New("it still runs")
		}
		return nil
	})
	began := time.Now()
	must("WireGuard", wgTries, func() error {
		if time.Since(began) > wgMost {
			return errors.New("it takes too long")
		}
		return removeWireGuard(l, say)
	})
	clean := 0 // Windows can write it once more just after the adapter went: two looks without one
	must("Windows' entry of the tunnel's network", fileTries, func() error {
		if foreign || unsure {
			return nil // it can be that tunnel's; when Windows did not say whose that one is, all of this comes again
		}
		found, err := l.ForgetNetwork()
		if clean++; found || err != nil {
			clean = 0
		}
		if err == nil && clean < 2 {
			err = errors.New("it is looked for once more")
		}
		return err
	})
	if stopped() {
		return
	}
	if all {
		say("support: the files are next, this log is one of them")
		l.CloseLog()
	}
	for _, n := range streamFiles {
		if all || n != ServiceLog { // the log says what stays
			remove(Folder + `\` + n)
		}
	}
	must(workFolder, fileTries, func() error {
		if err := l.Ours(workFolder); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
	if !all || stopped() {
		return // a folder that is not ours is among the reasons
	}
	for _, n := range workFiles {
		remove(workFolder + `\` + n)
	}
	if !all || stopped() {
		return
	}
	must("the service", fileTries, l.ForgetService)
	if !all {
		return
	}
	// From here on nobody comes back by itself, and nothing but these is left.
	remove(workFolder + `\` + recordName)
	if err := l.Remove(workFolder); err != nil && !errors.Is(err, os.ErrNotExist) { // only when nothing is in it
		l.Say("support: " + workFolder + " stays, something is in it: " + err.Error())
	}
	remove(Folder + `\` + GuardName)
	removeOwn(l)
}

// removeOwn: this program's own file and the two folders wait for the next start of Windows, in this order.
func removeOwn(l Leftovers) {
	own, err := l.Retire()
	if err != nil {
		// The next session's program would have this name, and Windows would delete that one. The tool
		// deletes this file when it is opened again.
		l.Say("support: " + own + " stays, it keeps its name: " + err.Error())
		return
	}
	for _, p := range []string{own, Folder, parentFolder} {
		if err := l.AtRestart(p); err != nil {
			l.Say("support: Windows was not told to delete " + p + ": " + err.Error())
		}
	}
}

// removeWireGuard is one try. nil: no WireGuard of the tool's is there any more.
func removeWireGuard(l Leftovers, say func(string, ...any)) error {
	what, code, why := aboutWireGuard(l.WireGuard())
	switch what {
	case wgNothing:
		say("support: WireGuard: %s", why)
		return nil
	case wgAskAgain:
		return errors.New(why)
	case wgForget:
		say("support: WireGuard: %s", why)
		return l.ForgetWireGuard()
	}
	say("support: WireGuard is uninstalled: %s", why)
	gone, err := l.Uninstall(code)
	if !gone {
		if err == nil {
			err = errors.New("Windows still lists it")
		}
		return err
	}
	return l.ForgetWireGuard()
}
