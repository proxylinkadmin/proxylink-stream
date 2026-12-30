// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && !support

package xfer

import (
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// RunPlaces (rules_managed.go): PowerShell's program folders, and the Startup and PowerShell
// folders of every profile on Windows' list: where they normally are, and where that person
// moved them to, which can be read only while they are signed in and by an administrator. A
// session that is no administrator's cannot write to other people's folders either way.
//
// Only a list that does not open fails it. One entry that names no folder, or none on this
// PC, says nothing of the others.
func (fs WinFS) RunPlaces() (p RunPlaces, err error) {
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, profileList, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return p, err
	}
	defer list.Close()
	if p.Homes, _, err = fs.folderOf(list, "ProfilesDirectory"); err != nil {
		return p, err
	}
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return p, err
	}
	folder := func(id *windows.KNOWNFOLDERID) (out []string) {
		if at, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY); err == nil && at != "" {
			out = fs.asNamedAndReal(at)
		}
		return out
	}
	p.addPrograms(append(folder(windows.FOLDERID_System), folder(windows.FOLDERID_SystemX86)...),
		append(folder(windows.FOLDERID_ProgramFiles), folder(windows.FOLDERID_ProgramFilesX86)...))
	if at, _, err := fs.folderOf(list, "Default"); err == nil { // what a new profile is made from
		for _, one := range at {
			p.add(one)
		}
	}
	for _, sid := range sids {
		k, err := registry.OpenKey(list, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		at, _, err := fs.folderOf(k, "ProfileImagePath")
		k.Close()
		if err != nil {
			continue
		}
		for _, one := range at {
			p.add(one)
		}
		fs.moved(&p, sid, at[0])
	}
	// a junction in one of them: only where the profile opens, so where a write could follow it
	open := map[string]bool{}
	for _, one := range p.Profiles {
		if d, err := fs.OpenDir(one); err == nil {
			d.Close()
			open[one] = true
		}
	}
	real := func(list []string) (out []string) {
		seen := map[string]bool{}
		for _, s := range list {
			if seen[strings.ToLower(s)] {
				continue
			}
			seen[strings.ToLower(s)] = true
			out = append(out, s)
			for one := range open {
				if under(s, one) {
					out = append(out, fs.asNamedAndReal(s)[1:]...)
					break
				}
			}
		}
		return out
	}
	p.Startup, p.PowerShell = real(p.Startup), real(p.PowerShell)
	return p, nil
}

// moved: where the person sid keeps Startup and Documents, by their own settings.
func (fs WinFS) moved(p *RunPlaces, sid, profile string) {
	k, err := registry.OpenKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	folder := func(value string) []string {
		s, _, err := k.GetStringValue(value)
		if err != nil {
			return nil
		}
		const home = "%userprofile%"
		if len(s) >= len(home) && strings.EqualFold(s[:len(home)], home) {
			s = profile + s[len(home):] // theirs: our own process's is another
		} else if s, err = registry.ExpandString(s); err != nil {
			return nil
		}
		s = strings.TrimRight(s, `\`)
		if root, kind, _, err := splitWinPath(s); err != nil || !localRoot(root, kind) {
			return nil // on a share: refused as one
		}
		return fs.asNamedAndReal(s)
	}
	p.Startup = append(p.Startup, folder("Startup")...)
	for _, docs := range folder("Personal") {
		p.addDocuments(docs)
	}
}
