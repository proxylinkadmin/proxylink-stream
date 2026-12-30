// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && support

package xfer

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Profiles (rules_support.go): an entry with no folder is no profile yet; anything else
// that cannot be read fails the whole list, and one without this process's own user too.
// Not a profile that is listed and cannot be found out about: it may be long gone, or in a
// folder this person may not list. In the second case that whole folder is another
// person's (whereIs, shut), but for the person's own profile in it.
func (fs WinFS) Profiles() (p Profiles, err error) {
	me, err := fs.OwnSID()
	if err != nil {
		return p, err
	}
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, profileList, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return p, err
	}
	defer list.Close()
	if p.Users, _, err = fs.folderOf(list, "ProfilesDirectory"); err != nil {
		return p, err
	}
	if p.Public, _, err = fs.folderOf(list, "Public"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return p, err
	}
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return p, err
	}
	for _, sid := range sids {
		k, err := registry.OpenKey(list, sid, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue // removed since
		}
		if err != nil {
			return p, err
		}
		at, shut, err := fs.folderOf(k, "ProfileImagePath")
		k.Close()
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return p, err
		}
		// ".bak": the person's real profile, while Windows gives them a temporary one
		if strings.EqualFold(sid, me) || strings.EqualFold(sid, me+".bak") {
			p.Own = append(p.Own, at...)
		} else {
			p.Others = append(p.Others, at...)
			if shut != "" {
				p.Others = append(p.Others, shut)
			}
		}
	}
	if len(p.Own) == 0 {
		return p, ErrNotFound
	}
	return p, nil
}

// WhereIs (rules_support.go).
func (fs WinFS) WhereIs(p string) string { at, _ := fs.whereIs(p, 0); return at }

// ThisPC (rules_support.go).
func (WinFS) ThisPC() (names []string, addrs []netip.Addr, err error) {
	for _, kind := range []uint32{windows.ComputerNameNetBIOS, windows.ComputerNameDnsHostname, windows.ComputerNameDnsFullyQualified} {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if err := windows.GetComputerNameEx(kind, &buf[0], &n); err != nil {
			return nil, nil, err
		}
		names = append(names, windows.UTF16ToString(buf[:n]))
	}
	nets, err := net.InterfaceAddrs()
	if err != nil {
		return nil, nil, err
	}
	for _, n := range nets {
		if p, err := netip.ParsePrefix(n.String()); err == nil {
			addrs = append(addrs, p.Addr())
		}
	}
	return names, addrs, nil
}
