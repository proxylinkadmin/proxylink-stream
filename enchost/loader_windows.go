// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package enchost

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procSetProcessMitigationPolicy = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessMitigationPolicy")

const (
	processImageLoadPolicy = 10 // PROCESS_MITIGATION_POLICY ProcessImageLoadPolicy
	// PROCESS_MITIGATION_IMAGE_LOAD_POLICY bits: NoRemoteImages,
	// NoLowMandatoryLabelImages, PreferSystem32Images.
	imageLoadFlags = 1 | 2 | 4
)

// HardenLoader is the encoder host's first act, before anything
// loads a DLL by name: with "strict" a DLL asked for by bare name is looked
// for only in System32 and the program's own folder (never the working
// folder, never PATH, where a folder users can write would hand them a
// SYSTEM-started process); in both modes no image from a network share or
// labelled Low is loaded, and System32's copy is preferred. A DLL loaded by
// full path (NVIDIA's transform from its DriverStore folder, by its COM
// registration) is unaffected by the search order; whether its own siblings
// load is measured on a real PC. Fails closed: the caller ends the child on an error.
func HardenLoader(mode string) error {
	if mode == "strict" {
		if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32 | windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR); err != nil {
			return fmt.Errorf("SetDefaultDllDirectories: %w", err)
		}
	}
	pol := uint32(imageLoadFlags)
	r, _, e := procSetProcessMitigationPolicy.Call(processImageLoadPolicy, uintptr(unsafe.Pointer(&pol)), unsafe.Sizeof(pol))
	if r == 0 {
		return errors.Join(errors.New("SetProcessMitigationPolicy(image load)"), e)
	}
	return nil
}

// TokenReport says what this process runs with, for the token-level
// measurements: its integrity, its privileges, whether SYSTEM and Administrators are
// deny-only, its restricting SIDs and whether it is write-restricted. Read from its own token, never from what the worker asked for.
func TokenReport() string {
	t := windows.GetCurrentProcessToken()
	var parts []string
	var buf [256]byte
	var n uint32
	if err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &buf[0], uint32(len(buf)), &n); err == nil {
		tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
		s := tml.Label.Sid
		rid := s.SubAuthority(uint32(s.SubAuthorityCount()) - 1)
		word := map[uint32]string{0: "untrusted", 0x1000: "low", 0x2000: "medium", 0x2100: "medium+", 0x3000: "high", 0x4000: "system"}[rid]
		if word == "" {
			word = fmt.Sprintf("%#x", rid)
		}
		parts = append(parts, "integrity "+word)
	} else {
		parts = append(parts, "integrity unknown ("+err.Error()+")")
	}
	pb := make([]byte, 4096)
	if err := windows.GetTokenInformation(t, windows.TokenPrivileges, &pb[0], uint32(len(pb)), &n); err == nil {
		tp := (*windows.Tokenprivileges)(unsafe.Pointer(&pb[0]))
		var cn windows.LUID
		cnp, _ := windows.UTF16PtrFromString("SeChangeNotifyPrivilege")
		_ = windows.LookupPrivilegeValue(nil, cnp, &cn)
		other := 0
		for _, p := range tp.AllPrivileges() {
			if p.Luid != cn {
				other++
			}
		}
		parts = append(parts, fmt.Sprintf("privileges %d (other than SeChangeNotify: %d)", tp.PrivilegeCount, other))
	} else {
		parts = append(parts, "privileges unknown")
	}
	sys, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	adm, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	state := func(name string, want *windows.SID) {
		if want == nil {
			return
		}
		if u, err := t.GetTokenUser(); err == nil && windows.EqualSid(u.User.Sid, want) {
			parts = append(parts, name+" "+sidState(u.User.Attributes, true))
			return
		}
		if g, err := t.GetTokenGroups(); err == nil {
			for _, a := range g.AllGroups() {
				if windows.EqualSid(a.Sid, want) {
					parts = append(parts, name+" "+sidState(a.Attributes, false))
					return
				}
			}
		}
		parts = append(parts, name+" absent")
	}
	state("SYSTEM", sys)
	state("Administrators", adm)
	parts = append(parts, restrictingReport(t), writeRestrictedReport(t))
	return strings.Join(parts, ", ")
}

// restrictingReport names the token's restricting SIDs (TokenRestrictedSids),
// "restricting none" when it has none (levels low, low-deny, low-deny-desk).
func restrictingReport(t windows.Token) string {
	buf := make([]uint64, 512) // 4 kB, 8-byte aligned
	var n uint32
	if err := windows.GetTokenInformation(t, windows.TokenRestrictedSids, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n); err != nil {
		return "restricting unknown (" + err.Error() + ")"
	}
	g := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
	var sids []string
	for _, a := range g.AllGroups() {
		sids = append(sids, a.Sid.String())
	}
	if len(sids) == 0 {
		return "restricting none"
	}
	return "restricting " + strings.Join(sids, " ")
}

// tokenAccessInformation is the head of TOKEN_ACCESS_INFORMATION, up to and
// including Flags (the documented layout; pointers first).
type tokenAccessInformation struct {
	SidHash, RestrictedSidHash, Privileges uintptr
	AuthenticationID                       windows.LUID
	TokenType, ImpersonationLevel          uint32
	MandatoryPolicy                        uint32
	Flags                                  uint32
}

const tokenWriteRestrictedFlag = 0x8 // TOKEN_WRITE_RESTRICTED in winnt.h

// writeRestrictedReport reads TOKEN_WRITE_RESTRICTED from the token's own
// flags (TokenAccessInformation), never from what the worker asked for.
func writeRestrictedReport(t windows.Token) string {
	buf := make([]uint64, 8192) // 64 kB: the class carries the hashes and privileges too
	var n uint32
	if err := windows.GetTokenInformation(t, windows.TokenAccessInformation, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n); err != nil {
		return "write-restricted unknown (" + err.Error() + ")"
	}
	ti := (*tokenAccessInformation)(unsafe.Pointer(&buf[0]))
	if ti.Flags&tokenWriteRestrictedFlag != 0 {
		return "write-restricted yes"
	}
	return "write-restricted no"
}

func sidState(attr uint32, user bool) string {
	switch {
	case attr&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0:
		return "deny-only"
	case user || attr&windows.SE_GROUP_ENABLED != 0:
		return "enabled"
	}
	return "disabled"
}
