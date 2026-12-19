// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package devkey

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SDDL strings. P = protected: nothing is inherited from the parent.
const (
	sddlFolder = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" // SYSTEM and Administrators, inherited by what is made inside
	sddlSecret = "D:P(A;;FA;;;SY)"                     // SYSTEM alone
	sddlPublic = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	// sddlRoot: the install root. SYSTEM and Administrators full;
	// Users read and execute (0x1200a9 = FILE_GENERIC_READ|FILE_GENERIC_EXECUTE):
	// the notice and clipboard helpers run streamer.exe with the console
	// USER's token. The store inside it is created protected (sddlFolder), so
	// it inherits none of the Users entry.
	sddlRoot = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	// ownerAdmins: a folder of ours is BORN owned by Administrators. An
	// existing one is never re-owned: its owner is checked.
	ownerAdmins = "O:BA"
)

func sa(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// trustedOwner: SYSTEM or the Administrators group.
func trustedOwner(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !o.IsWellKnown(windows.WinLocalSystemSid) && !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return fmt.Errorf("devkey: %s is owned by %s, not by SYSTEM or Administrators: refused", path, o.String())
	}
	return nil
}

func notReparse(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("devkey: %s is a reparse point: refused", path)
	}
	return nil
}

func mkOrCheck(dir string) error { return mk(dir, sddlFolder, true) }

// mk makes dir BORN with sddl (owner Administrators, protected DACL: no user
// entry is ever on it, not even for an instant), or, when it exists, checks
// it is not a reparse point and is owned by SYSTEM or Administrators (a
// folder somebody else made is NEVER adopted or re-permissioned: refused),
// and then, when ours, applies the protected DACL again so no stray entry
// survives. Never MkdirAll: only the last element is created.
func mk(dir, sddl string, ours bool) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	// Born owned by Administrators. A creator that may not assign that owner
	// (a token without the Administrators group as an owner group) gets its
	// own default owner instead: SYSTEM for the service, still trusted.
	s, err := sa(ownerAdmins + sddl)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(p, s)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		if s, err = sa(sddl); err != nil {
			return err
		}
		err = windows.CreateDirectory(p, s)
	}
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("devkey: create %s: %w", dir, err)
	}
	if err := Ours(dir); err != nil {
		return err
	}
	if !ours {
		return nil // an existing parent we did not make is checked, never re-permissioned
	}
	// Ours: (re)apply the protected DACL so no user ACE survives.
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// Ours: a folder that is not a reparse point and whose owner is SYSTEM or
// Administrators. Exported for the uninstall's legacy
// store (winsvc).
func Ours(path string) error {
	if err := notReparse(path); err != nil {
		return err
	}
	return trustedOwner(path)
}

// parentClosed reads path's owner and DACL and asks ParentClosed (paths.go).
func parentClosed(path string) error {
	if err := notReparse(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	var aces []ACE
	if dacl != nil {
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var a *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &a); err != nil {
				return err
			}
			e := ACE{Type: a.Header.AceType, Flags: a.Header.AceFlags, Mask: uint32(a.Mask)}
			if e.Type == aceAllowed || e.Type == aceDenied {
				e.SID = (*windows.SID)(unsafe.Pointer(&a.SidStart)).String()
			}
			aces = append(aces, e)
		}
	}
	return ParentClosed(path, o.String(), aces, dacl != nil)
}

// PrepareRoot: the install root, made the safe way. Its parent
// (C:\Program Files) must be closed; the root is created born with sddlRoot,
// or, existing, must be ours and gets sddlRoot again. Called by the install
// (an administrator), never by the worker.
func PrepareRoot() error {
	if err := parentClosed(filepath.Dir(Root)); err != nil {
		return err
	}
	return mk(Root, sddlRoot, true)
}

func prepare(dir string) error {
	parent := filepath.Dir(dir)
	if IsRoot(parent) {
		// The store in our install root. The root is created here only when
		// it is missing (the install calls PrepareRoot itself); existing, it
		// is checked and left as it is (the worker never re-permissions it).
		if err := parentClosed(filepath.Dir(parent)); err != nil {
			return err
		}
		if err := mk(parent, sddlRoot, false); err != nil {
			return err
		}
	} else if err := mk(parent, sddlFolder, false); err != nil {
		// `run -store DIR` in a test: the parent is checked, never re-permissioned.
		return err
	}
	return mkOrCheck(dir)
}

func writeNew(path string, data []byte, secret bool) error {
	sddl := sddlPublic
	if secret {
		sddl = sddlSecret
	}
	s, err := sa(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// CREATE_NEW: never write through a file or link somebody else made.
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, s, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("devkey: create %s: %w", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readShared: read a whole file opened with read, write AND delete sharing, so a rename over it
// (ReplacePublic) is never refused because a reader holds it (os.ReadFile shares no delete).
func readShared(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}
