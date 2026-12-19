// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winproc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A private desktop for ONE child whose token cannot pass the
// DACL of the window station and desktop it would otherwise connect to by
// name (level low-deny-desk), or that the console user must not reach with
// messages or hooks (level low-desk). Windows connects a
// starting process to an INHERITED window station handle and an INHERITED
// desktop handle before it tries a name ("Process Connection to a Window Station", "Thread Connection
// to a Desktop": "When a process is connecting to a window station, the
// system searches the process's handle table for inherited handles. The
// system uses the first window station handle it finds."; the same for a
// desktop). So the worker, which may open them, hands the child two handles
// with limited rights through the explicit handle list. The caller also names
// the desktop in lpDesktop; whether Windows then takes the handles or the
// name is NOT shown, so a token that cannot open the
// desktop by name (low-deny-desk) may still be refused. A's token (low-desk)
// passes either way: SYSTEM is enabled in it.
//
// The desktop is the child's alone (Chromium's sandbox does the same for
// its targets: "applications that have windows on the same desktop are also
// effectively in the same security context"): its DACL grants SYSTEM only,
// its owner is SYSTEM, its label Low, and its name is 128 random bits, so a
// user cannot have made it first (CreateDesktop opens an existing desktop of
// that name; the owner check below refuses one that is not ours).

var (
	moduser32                   = windows.NewLazySystemDLL("user32.dll")
	procGetProcessWindowStation = moduser32.NewProc("GetProcessWindowStation")
	procGetUserObjectInfo       = moduser32.NewProc("GetUserObjectInformationW")
	procCreateDesktopW          = moduser32.NewProc("CreateDesktopW")
	procCloseDesktop            = moduser32.NewProc("CloseDesktop")
	procCloseWindowStation      = moduser32.NewProc("CloseWindowStation")
)

const (
	uoiName = 2 // UOI_NAME

	// What the child's window station handle may do: read attributes, the
	// global atom table (user32 registers its classes and messages there),
	// enumerate. NOT: the clipboard, create a desktop, read the screen,
	// exit Windows, write attributes.
	WinstaChildRights = 0x0002 | 0x0020 | 0x0001 | 0x0100 // READATTRIBUTES | ACCESSGLOBALATOMS | ENUMDESKTOPS | ENUMERATE
	// What the child's desktop handle may do: its own objects and windows
	// (Media Foundation and D3D may make a hidden window). NOT: hooks,
	// journal record or playback, switch the desktop, WRITE_DAC, WRITE_OWNER,
	// DELETE.
	DesktopChildRights = 0x0001 | 0x0002 | 0x0004 | 0x0080 // READOBJECTS | CREATEWINDOW | CREATEMENU | WRITEOBJECTS
	readControl        = 0x00020000

	// privateDeskSDDL: owner SYSTEM, only SYSTEM in the DACL (protected),
	// label Low (no-write-up).
	privateDeskSDDL = "O:SYD:P(A;;GA;;;SY)S:(ML;;NW;;;LW)"
)

// Desk is one private desktop. Winsta and Desktop are inheritable handles
// for the child's handle list; Name is "<window station>\<desktop>" for
// STARTUPINFO.lpDesktop, so that if Windows ever took the name instead of
// the handles, the child lands on this desktop (and is refused by its DACL,
// visibly) and never on the user's.
type Desk struct {
	Winsta, Desktop windows.Handle
	Name            string
}

// DeskName builds "<window station>\plenc-<32 hex>". Exported for the tests.
func DeskName(winsta string, random []byte) string {
	return winsta + `\plenc-` + hex.EncodeToString(random)
}

// NewPrivateDesktop makes the desktop on THIS process's window station. No
// process-wide SetProcessWindowStation (the worker's capture threads use the
// window station at the same time), so it is always on the worker's own
// window station (winsta0 in the console session).
func NewPrivateDesktop() (*Desk, error) {
	cur := windows.CurrentProcess()
	ws, _, e := procGetProcessWindowStation.Call()
	if ws == 0 {
		return nil, fmt.Errorf("GetProcessWindowStation: %w", e)
	}
	wsName, err := objectName(windows.Handle(ws))
	if err != nil {
		return nil, fmt.Errorf("window station name: %w", err)
	}
	var d Desk
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	// the process's own handle is never closed or made inheritable: a copy
	if err := windows.DuplicateHandle(cur, windows.Handle(ws), cur, &d.Winsta, WinstaChildRights, true, 0); err != nil {
		return nil, fmt.Errorf("window station handle for the child: %w", err)
	}
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	full := DeskName(wsName, rnd)
	short := full[len(wsName)+1:]
	sd, err := windows.SecurityDescriptorFromString(privateDeskSDDL)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	np, err := windows.UTF16PtrFromString(short)
	if err != nil {
		return nil, err
	}
	h, _, e := procCreateDesktopW.Call(uintptr(unsafe.Pointer(np)), 0, 0, 0,
		uintptr(DesktopChildRights|readControl), uintptr(unsafe.Pointer(&sa)))
	if h == 0 {
		return nil, fmt.Errorf("CreateDesktop: %w", e)
	}
	ours := windows.Handle(h)
	defer procCloseDesktop.Call(uintptr(ours))
	if err := ownedBySystem(ours); err != nil {
		return nil, err
	}
	if err := windows.DuplicateHandle(cur, ours, cur, &d.Desktop, DesktopChildRights, true, 0); err != nil {
		return nil, fmt.Errorf("desktop handle for the child: %w", err)
	}
	d.Name = full
	ok = true
	return &d, nil
}

// Close lets go of the worker's copies. Once the child has its own (after
// Start), the desktop lives as long as the child.
func (d *Desk) Close() {
	if d == nil {
		return
	}
	if d.Desktop != 0 {
		procCloseDesktop.Call(uintptr(d.Desktop))
		d.Desktop = 0
	}
	if d.Winsta != 0 {
		procCloseWindowStation.Call(uintptr(d.Winsta))
		d.Winsta = 0
	}
}

func ownedBySystem(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_WINDOW_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("desktop owner: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("desktop owner: %w", err)
	}
	sys, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	if !windows.EqualSid(o, sys) {
		return errors.New("the private desktop is not owned by SYSTEM (a desktop of that name existed): refused")
	}
	return nil
}

// ObjectName is a window station's or desktop's name (UOI_NAME).
func ObjectName(h windows.Handle) (string, error) { return objectName(h) }

func objectName(h windows.Handle) (string, error) {
	var buf [256]uint16
	var n uint32
	r, _, e := procGetUserObjectInfo.Call(uintptr(h), uoiName, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return "", e
	}
	return windows.UTF16ToString(buf[:]), nil
}
