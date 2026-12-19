// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package devkey

import (
	"fmt"
	"strings"
)

// Where the stream keeps its files on a Windows PC.
//
// Earlier versions kept the store in C:\ProgramData\ProxyLink\stream. ProgramData lets
// every user create a folder and own it, so a standard user who made
// C:\ProgramData\ProxyLink before the first install made the install refuse
// (fail closed, a denial of service). The store now lives INSIDE the
// install folder, which is in Program Files: only an administrator can create
// a folder there, and the folder is born with its own protected ACL, owner
// Administrators (the same rules as ProxyLink's agent folder).
//
//	Root        C:\Program Files\ProxyLink Stream          SYSTEM, Administrators full; Users read+execute
//	                                                        (the notice and clipboard helpers run this exe
//	                                                        with the USER's token)
//	DefaultDir  C:\Program Files\ProxyLink Stream\store    SYSTEM, Administrators only (protected: Users
//	                                                        inherit nothing); device.key SYSTEM only
//
// Root is NOT inside C:\Program Files\ProxyLink, the agent's root: the
// agent's sweep renames aside every child folder it does not own
// (winsvc/uninstall.go).
const (
	Root       = `C:\Program Files\ProxyLink Stream`
	DefaultDir = Root + `\store`
	// LegacyDir: the store of earlier versions. Never used again; the
	// uninstall removes it only when it is provably ours (not a link, owner
	// SYSTEM or Administrators, and the same for its parent).
	LegacyDir = `C:\ProgramData\ProxyLink\stream`
)

// Well-known SIDs a closed parent may be owned by or grant write to (the
// agent's parent-folder check): SYSTEM, Administrators, TrustedInstaller.
const (
	sidSystem          = "S-1-5-18"
	sidAdmins          = "S-1-5-32-544"
	sidTrustedInst     = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner    = "S-1-3-0"
	aceAllowed         = 0
	aceDenied          = 1
	aceFlagInheritOnly = 0x08
)

// badForParent: the rights that let a holder create, delete, rename or
// re-permission inside a folder: WriteData/CreateFiles, AppendData/
// CreateDirectories, DeleteChild, Delete, WriteDAC, WriteOwner, GenericAll,
// GenericWrite. The same bits as the agent's parent-folder check.
const badForParent = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

// ACE is one access control entry as read from a folder, reduced to what
// ParentClosed needs.
type ACE struct {
	Type  byte // 0 allowed, 1 denied, anything else: refused
	Flags byte
	Mask  uint32
	SID   string
}

func trusted(sid string) bool {
	return sid == sidSystem || sid == sidAdmins || sid == sidTrustedInst
}

// ParentClosed: may a folder of ours be made (or kept) in a folder with this
// owner and these entries? Only when the owner is SYSTEM, Administrators or
// TrustedInstaller and no allowed entry gives anybody else a right that
// creates, deletes or re-permissions inside it (CREATOR OWNER on an
// inherit-only entry applies to children only, so it is skipped, as in the agent's check).
// An entry type it does not know is refused: unknown is never "closed".
// Pure, so it is tested here; store_windows.go reads the real folder.
func ParentClosed(path, owner string, aces []ACE, daclPresent bool) error {
	if !trusted(owner) {
		return fmt.Errorf("devkey: %s is owned by %s, not by SYSTEM, Administrators or TrustedInstaller: refused", path, owner)
	}
	if !daclPresent {
		return fmt.Errorf("devkey: %s has no access list (everybody may write): refused", path)
	}
	for _, a := range aces {
		switch a.Type {
		case aceDenied:
			continue
		case aceAllowed:
		default:
			return fmt.Errorf("devkey: %s has an access entry of type %d that is not read here: refused", path, a.Type)
		}
		if trusted(a.SID) {
			continue
		}
		if a.SID == sidCreatorOwner && a.Flags&aceFlagInheritOnly != 0 {
			continue
		}
		if a.Mask&badForParent != 0 {
			return fmt.Errorf("devkey: %s lets %s create or change things in it (mask 0x%x): refused", path, a.SID, a.Mask)
		}
	}
	return nil
}

// winFold: a Windows path folded for comparison.
func winFold(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	for len(p) > 3 && strings.HasSuffix(p, `\`) {
		p = p[:len(p)-1]
	}
	return p
}

// IsRoot: is dir our install root (the one folder the store's preparation
// may create with the root ACL)?
func IsRoot(dir string) bool { return winFold(dir) == winFold(Root) }
