// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"regexp"
	"strings"
	"time"
)

// WireGuard, when the tool installed it. The support tool decides by the same rules at the end of a session
// (its trust.go); these are for when it was killed.
//
// THE PROOF is the tool's note in the registry, in a key only administrators can write. The tool writes it
// BEFORE its installer starts, and only when Windows listed no WireGuard, and completes it afterwards. No note,
// or one that does not fit what is there now: the WireGuard is somebody's, and stays. So does one that
// somebody has started to use meanwhile.

// WGEntry is one entry of WireGuard's own installer in Windows' list of installed programs.
type WGEntry struct {
	Code          string // its product code
	InstallSource string // the folder it was installed from
	InstallDate   string
	View32        bool // it is in the 32-bit half of the registry
}

// WGNote is the tool's note.
type WGNote struct {
	Installing bool // written before the installer started
	Installed  bool // completed: the rest is filled in
	WGEntry
	FolderCreated time.Time // of WireGuard's own folder
}

// WGFacts is what is on the PC now.
type WGFacts struct {
	// Failed: one of the questions got no answer. That is never read as "nothing there".
	Failed        error
	Note          WGNote
	Program       bool // wireguard.exe is there
	Entries       []WGEntry
	FolderCreated time.Time
	Configs       []string // what is in WireGuard's folder for the settings of tunnels
	OurTunnel     bool     // the service of the tool's tunnel is there
	Tunnels       []string // the services of all other tunnels
	Manager       bool     // somebody opened WireGuard's window
	Policy        bool     // somebody made a setting for WireGuard
	Managed       bool     // a sign that this PC is managed with ProxyLink
}

type wgAnswer int

const (
	wgNothing wgAnswer = iota // there is no note of ours
	wgAskAgain
	wgForget // it is not ours, or no longer, or gone: the note goes and nothing else
	wgUninstall
)

var guidRE = regexp.MustCompile(`\A\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}\z`)

// aboutWireGuard decides. code: what to uninstall.
func aboutWireGuard(f WGFacts) (what wgAnswer, code, why string) {
	n := f.Note
	switch {
	case f.Failed != nil:
		return wgAskAgain, "", "Windows did not say: " + f.Failed.Error()
	case !n.Installing && !n.Installed:
		return wgNothing, "", "there is no note that the tool installed a WireGuard; one that is there stays"
	case len(f.Entries) == 0 && !f.Program:
		return wgForget, "", "it is not installed"
	case len(f.Entries) == 0 && !n.Installed:
		return wgAskAgain, "", "its installation is not complete"
	case len(f.Entries) != 1 || f.Entries[0].View32 || !guidRE.MatchString(f.Entries[0].Code):
		return wgForget, "", "it is not the one the tool installed, and stays"
	}
	e := f.Entries[0]
	if e.InstallSource == "" || e.InstallDate == "" {
		return wgAskAgain, "", "Windows did not say where it was installed from"
	}
	if n.Installed {
		if !strings.EqualFold(e.Code, n.Code) || e.InstallSource != n.InstallSource || e.InstallDate != n.InstallDate ||
			n.FolderCreated.IsZero() || !f.FolderCreated.Equal(n.FolderCreated) {
			return wgForget, "", "it is not the one the tool installed, and stays"
		}
	} else if !strings.EqualFold(strings.TrimRight(e.InstallSource, `\`), workFolder) {
		// Killed before the note was completed. Only administrators can put an installer in our folder.
		return wgForget, "", "it was installed from another folder than the tool's, and stays"
	}
	if f.OurTunnel {
		return wgAskAgain, "", "the tool's tunnel is still there"
	}
	if len(f.Tunnels) > 0 || len(f.Configs) > 0 || f.Manager || f.Policy || f.Managed {
		return wgForget, "", "somebody uses it by now, and it stays"
	}
	return wgUninstall, e.Code, "the tool installed it and nobody else uses it"
}

// adapter is a connection that Windows has in its list, with or without the device it was made for.
type adapter struct {
	id, name, device string
	present          bool // Windows knows the device
}

// deadAdapters: which are what a power cut left of our tunnel: a WireGuard adapter with the tunnel's name that is no
// device any more. alone: no other WireGuard adapter is known, so Windows' count of them is ours too.
func deadAdapters(all []adapter) (dead []string, alone bool) {
	alone = true
	for _, a := range all {
		switch {
		case !strings.EqualFold(a.device, `SWD\WireGuard\`+a.id): // another kind
		case a.name != tunnelName || a.present || !guidRE.MatchString(a.id): // somebody else's, or WireGuard's to remove
			alone = false
		default:
			dead = append(dead, a.id)
		}
	}
	return dead, alone && len(dead) > 0
}
