// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package keyprobe

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

// Available: this build can look at the focused element (the input build for Windows).
const Available = true

var (
	user32                        = windows.NewLazySystemDLL("user32.dll")
	ole32                         = windows.NewLazySystemDLL("ole32.dll")
	procGetGUIThreadInfo          = user32.NewProc("GetGUIThreadInfo")
	procGetClassNameW             = user32.NewProc("GetClassNameW")
	procGetWindowLongPtrW         = user32.NewProc("GetWindowLongPtrW")
	procOpenInputDesktop          = user32.NewProc("OpenInputDesktop")
	procGetThreadDesktop          = user32.NewProc("GetThreadDesktop")
	procCloseDesktop              = user32.NewProc("CloseDesktop")
	procGetUserObjectInformationW = user32.NewProc("GetUserObjectInformationW")
	procCoInitializeEx            = ole32.NewProc("CoInitializeEx")
	procCoUninitialize            = ole32.NewProc("CoUninitialize")
	procCoCreateInstance          = ole32.NewProc("CoCreateInstance")
)

// uiaTimeoutMs: UI Automation's own limits for a provider that does not answer (IUIAutomation2,
// Windows 8+). The probe's 20 ms is the input loop's limit; these keep the probe's THREAD from
// hanging in one provider for UIA's default of seconds, so it is free again for a later key.
const uiaTimeoutMs = 200

// Windows: the Start for the worker. It runs on the probe's OS thread: COM in the multithreaded
// apartment and one CUIAutomation object, kept for the probe's life.
func Windows() (Reader, func(), error) {
	r, _, _ := procCoInitializeEx.Call(0, winabi.COINIT_MULTITHREADED)
	if err := winabi.Check(r); err != nil {
		return nil, nil, err
	}
	var uia *winabi.Obj
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&winabi.CLSID_CUIAutomation)), 0, winabi.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&winabi.IID_IUIAutomation)), uintptr(unsafe.Pointer(&uia)))
	if winabi.Check(hr) != nil {
		uia = nil // the classic Edit check still answers; everything else is NotKnown
	} else if u2, err := uia.QueryInterface(&winabi.IID_IUIAutomation2); err == nil {
		u2.Call(winabi.IUIAutomation2_put_ConnectionTimeout, uiaTimeoutMs)
		u2.Call(winabi.IUIAutomation2_put_TransactionTimeout, uiaTimeoutMs)
		winabi.Release(&u2)
	}
	stop := func() {
		winabi.Release(&uia)
		procCoUninitialize.Call()
	}
	return func() keyfield.Field { return look(uia) }, stop, nil
}

// look: one answer, NotKnown on anything unsure. Order: the input desktop must be "Default" and the
// thread's own (never the secure desktop: LogonUI, UAC, a lock); the focused window from
// GetGUIThreadInfo; a classic Edit or RichEdit is answered by its ES_PASSWORD style; anything else
// by UI Automation's IsPassword of the focused element; then the desktop and the focused window
// are read AGAIN and must be what they were (a focus that moved during the look is not known).
func look(uia *winabi.Obj) keyfield.Field {
	if !onDefaultDesktop() {
		return keyfield.NotKnown
	}
	hw := focusWindow()
	if hw == 0 {
		return keyfield.NotKnown // nothing has the keyboard focus that we can see
	}
	f := keyfield.NotKnown
	if isEditClass(className(hw)) {
		style, _, _ := procGetWindowLongPtrW.Call(hw, winabi.GWL_STYLE)
		f = keyfield.Clear
		if style&winabi.ES_PASSWORD != 0 {
			f = keyfield.Secret
		}
	} else if uia != nil {
		f = uiaIsPassword(uia)
	}
	if f == keyfield.NotKnown || !onDefaultDesktop() || focusWindow() != hw {
		return keyfield.NotKnown
	}
	return f
}

func uiaIsPassword(uia *winabi.Obj) keyfield.Field {
	var el *winabi.Obj
	if uia.Do(winabi.IUIAutomation_GetFocusedElement, uintptr(unsafe.Pointer(&el))) != nil || el == nil {
		return keyfield.NotKnown
	}
	defer winabi.Release(&el)
	var b int32 // BOOL
	if el.Do(winabi.IUIAutomationElement_get_CurrentIsPassword, uintptr(unsafe.Pointer(&b))) != nil {
		return keyfield.NotKnown
	}
	if b != 0 {
		return keyfield.Secret
	}
	return keyfield.Clear
}

func focusWindow() uintptr {
	var gt winabi.GUITHREADINFO
	gt.CbSize = uint32(unsafe.Sizeof(gt))
	if r, _, _ := procGetGUIThreadInfo.Call(0, uintptr(unsafe.Pointer(&gt))); r == 0 {
		return 0
	}
	return gt.HwndFocus
}

func className(hw uintptr) string {
	var buf [64]uint16
	n, _, _ := procGetClassNameW.Call(hw, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}

// isEditClass: the classic Win32 edit controls, whose ES_PASSWORD style is the field's own word.
func isEditClass(c string) bool {
	c = strings.ToLower(c)
	return c == "edit" || strings.HasPrefix(c, "richedit")
}

func deskName(h uintptr) string {
	var buf [64]uint16
	var need uint32
	if r, _, _ := procGetUserObjectInformationW.Call(h, winabi.UOI_NAME, uintptr(unsafe.Pointer(&buf[0])), unsafe.Sizeof(buf), uintptr(unsafe.Pointer(&need))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:])
}

// onDefaultDesktop: the input desktop is "Default" AND this thread is on "Default" (the worker runs on
// the user's desktop; a look from anywhere else names no field).
func onDefaultDesktop() bool {
	h, _, _ := procOpenInputDesktop.Call(0, 0, 0x0001) // DESKTOP_READOBJECTS
	if h == 0 {
		return false
	}
	in := deskName(h)
	procCloseDesktop.Call(h)
	own, _, _ := procGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	return in == "Default" && own != 0 && deskName(own) == "Default"
}
