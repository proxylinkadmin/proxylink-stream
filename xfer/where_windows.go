// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package xfer

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Where a folder is that may not open, or not be there: for the lists of folders that are
// protected (fs_windows.go, profiles_windows.go, runplaces_windows.go).

// profileList: where Windows keeps whose profile is where. Everybody may read it, only an
// administrator may change it.
const profileList = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// folderOf: the folder a value names, as it is written and as it resolves. shut: whereIs.
func (fs WinFS) folderOf(k registry.Key, value string) (out []string, shut string, err error) {
	s, _, err := k.GetStringValue(value)
	if err != nil {
		return nil, "", err
	}
	if s, err = registry.ExpandString(s); err != nil {
		return nil, "", err
	}
	s = strings.TrimRight(s, `\`)
	if _, _, _, err := splitWinPath(s); err != nil {
		return nil, "", err
	}
	out = fs.asNamedAndReal(s)
	_, shut = fs.whereIs(s, 0)
	return out, shut, nil
}

// asNamedAndReal: the folder p as it is written, and where it really is when that is
// somewhere else.
func (fs WinFS) asNamedAndReal(p string) []string {
	if at, _ := fs.whereIs(p, 0); !strings.EqualFold(at, p) {
		return []string{p, at}
	}
	return []string{p}
}

// whereIs: where the folder p really is, as far as this user can see it. The folder itself
// need not open (another person's profile does not): its entry is asked in the folder above
// it. Never followed by Windows, as in walk. What does not exist stays as it is written.
//
// shut: the folder above p that this user may not list, "" when there is none. Then nobody
// can say what p is there: it may be an 8.3 name or a link, and at is only what is written.
func (fs WinFS) whereIs(p string, hops int) (at, shut string) {
	if d, err := fs.OpenDir(p); err == nil {
		f, err := d.FinalPath()
		d.Close()
		if err == nil {
			return f, ""
		}
	}
	if strings.HasPrefix(p, `\\`) {
		return p, "" // a share: nothing above it is ours to ask
	}
	up, last := parentOf(p), lastPart(p)
	if len(up) == 2 {
		up += `\`
	}
	if up == p || hops > maxLinkHops {
		return p, ""
	}
	d, err := fs.OpenDir(up)
	if err != nil {
		at, shut := fs.whereIs(up, hops)
		if shut == "" && errors.Is(err, ErrDenied) {
			shut = at
		}
		return joinFinal(at, last), shut
	}
	defer d.Close()
	parent, err := d.FinalPath()
	if err != nil {
		return p, ""
	}
	at = joinFinal(parent, last)
	h, err := d.(*winDir).attrsOpen(last)
	if err != nil {
		return at, ""
	}
	defer windows.CloseHandle(h)
	attrs, tag, err := attrTag(h)
	if err == nil && childKind(attrs, tag) == ChildLink {
		if subst, rel, err := readLink(h); err == nil {
			if to, err := linkTarget(subst, rel, parent); err == nil {
				return fs.whereIs(strings.TrimRight(to, `\`), hops+1)
			}
		}
		return at, ""
	}
	if f, err := finalPath(h); err == nil {
		return f, "" // the long name, where the list has an 8.3 one
	}
	return at, ""
}
