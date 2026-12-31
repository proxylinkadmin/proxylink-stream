// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && support

package xfer

import (
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procAccessCheck = windows.NewLazySystemDLL("advapi32.dll").NewProc("AccessCheck")

const (
	fileAddFile      = 0x0002 // FILE_ADD_FILE
	fileAddSubfolder = 0x0004 // FILE_ADD_SUBDIRECTORY
	fileDeleteChild  = 0x0040 // FILE_DELETE_CHILD
)

// rights: of this process, set once before it reads its first request.
var rights struct {
	plain          windows.Token // 0: this process has the person's plain rights
	person, admins *windows.SID
}

// FullRights: this process has the person's full rights, and plain is the token of their plain ones: only to
// be asked about. The service made both (winsvc/fulltoken_windows.go). Windows' own linked token is not
// used here: with UAC off, and for the built-in Administrator, there is none.
func FullRights(plain uintptr) error {
	t := windows.Token(plain)
	of, err := t.GetTokenUser()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !of.User.Sid.Equals(me.User.Sid) {
		return ErrOtherUser
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	rights.plain, rights.person, rights.admins = t, me.User.Sid, admins
	return nil
}

func (WinFS) Full() bool { return rights.plain != 0 }

func (WinFS) OwnNew(person bool) error {
	owner := struct{ sid *windows.SID }{rights.admins}
	if person {
		owner.sid = rights.person
	}
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_DEFAULT, &t); err != nil {
		return err
	}
	defer t.Close()
	err := windows.SetTokenInformation(t, windows.TokenOwner, (*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner)))
	runtime.KeepAlive(owner.sid)
	return err
}

func (WinFS) PlainMay(d Dir, item string) bool {
	w, ok := d.(*winDir)
	if !ok || rights.plain == 0 {
		return false
	}
	dir, err := ntOpen(w.h, "", windows.READ_CONTROL, shareAll, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(dir)
	if !plainHas(dir, fileAddFile|fileAddSubfolder) {
		return false
	}
	if item == "" || plainHas(dir, fileDeleteChild) {
		return true
	}
	it, err := ntOpen(w.h, item, windows.READ_CONTROL, shareAll, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(it)
	return plainHas(it, windows.DELETE)
}

// plainHas: Windows' own answer: would the plain token get this access to what h is? The label counts too: a
// folder that takes nothing from an ordinary program is refused though its list would allow it.
func plainHas(h windows.Handle, access uint32) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	all := struct{ read, write, execute, all uint32 }{windows.FILE_GENERIC_READ, windows.FILE_GENERIC_WRITE, windows.FILE_GENERIC_EXECUTE, 0x1F01FF}
	var privs [256]byte
	n := uint32(len(privs))
	var granted, yes uint32
	r, _, _ := procAccessCheck.Call(uintptr(unsafe.Pointer(sd)), uintptr(rights.plain), uintptr(access), uintptr(unsafe.Pointer(&all)),
		uintptr(unsafe.Pointer(&privs[0])), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&granted)), uintptr(unsafe.Pointer(&yes)))
	runtime.KeepAlive(sd)
	return r != 0 && yes != 0 && granted&access == access
}

const steers = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER

// PlainSteers: every folder of the path is looked at, by its own name and never through a link. The first one that the
// person could swap has only such above it that they could not, so what is opened for it is really that one.
func (WinFS) PlainSteers(p string) bool {
	if rights.plain == 0 || len(p) < 4 || p[1:3] != `:\` {
		return true
	}
	for i := 2; i < len(p); {
		at, most := p[:i+1], uint32(fileDeleteChild|windows.WRITE_DAC|windows.WRITE_OWNER) // the drive's own folder
		if i > 2 {
			at, most = p[:i], fileDeleteChild|steers
		}
		if plainOwnsOr(at, most) {
			return true
		}
		next := strings.IndexByte(p[i+1:], '\\')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return plainOwnsOr(p, steers)
}

// plainOwnsOr: what is at p is the person's own, or their plain token gets one of these rights to it. An owner may
// change the list of rights whatever it says, and may still hold what they opened before they changed it.
func plainOwnsOr(p string, any uint32) bool {
	h, err := ntOpen(0, `\??\`+p, windows.READ_CONTROL, shareAll, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return true
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.Equals(rights.person) {
		return true
	}
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if any&bit != 0 && plainHas(h, bit) {
			return true
		}
	}
	return false
}

// Ours: see rules_support.go. Where Windows says these folders are, and where they are on nearly every PC: each as it is
// named and as it resolves, since one of them can be a link itself.
func (fs WinFS) Ours() (out []string) {
	for _, r := range []struct {
		id    *windows.KNOWNFOLDERID
		usual string
		in    []string
	}{
		{windows.FOLDERID_ProgramFiles, `C:\Program Files`, []string{`ProxyLink Support`, `ProxyLink Stream`, `ProxyLink`, `WireGuard\Data`, `uvnc bvba`, `uvnc`}},
		{windows.FOLDERID_ProgramFilesX86, `C:\Program Files (x86)`, []string{`uvnc bvba`, `uvnc`}},
		// WireGuard: our installer's proxylink.conf, with the tunnel's private key as plain text.
		// UltraVNC, above too: ultravnc.ini, with a managed PC's VNC password.
		{windows.FOLDERID_ProgramData, `C:\ProgramData`, []string{`ProxyLink`, `WireGuard`, `UltraVNC`}},
	} {
		roots := []string{r.usual}
		if p, err := windows.KnownFolderPath(r.id, 0); err == nil && !strings.EqualFold(p, r.usual) {
			roots = append(roots, p)
		}
		for _, root := range roots {
			for _, in := range r.in {
				out = append(out, fs.asNamedAndReal(joinFinal(root, in))...)
			}
		}
	}
	return out
}
