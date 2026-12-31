// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

import (
	"errors"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The clipboard, run ONLY by the helper process the service starts with the
// signed-in user's own token: the clipboard belongs to the user's
// session, holds the password manager's last copy, and is never touched by
// a SYSTEM process of ours. Text only (CF_UNICODETEXT).

var (
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalAlloc                = kernel32.NewProc("GlobalAlloc")
	procGlobalFree                 = kernel32.NewProc("GlobalFree")
	procGlobalLock                 = kernel32.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32.NewProc("GlobalUnlock")
	procGlobalSize                 = kernel32.NewProc("GlobalSize")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var ErrTooLong = errors.New("the clipboard text is longer than the limit")

// open: another program may hold the clipboard for a moment; try for 1 s.
func open() error {
	for i := 0; i < 20; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("the clipboard is held by another program")
}

// ClipPut sets the user's clipboard to units (helper process only).
func ClipPut(units []uint16) error {
	if len(units) == 0 || len(units) > input.MaxClipUnits {
		return ErrTooLong
	}
	if err := open(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	size := uintptr(2*len(units) + 2)
	h, _, e := procGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return e
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return e
	}
	dst := unsafe.Slice(globalPtr(p), len(units)+1)
	copy(dst, units)
	dst[len(units)] = 0
	procGlobalUnlock.Call(h)
	if r, _, e := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		procGlobalFree.Call(h) // only when the system did not take it
		return e
	}
	return nil
}

// ClipGet reads the user's clipboard text (helper process only), and the clipboard's number. The number is read while the
// clipboard is open, so nobody can change it between, and before the text is asked for: that may raise it, when the program
// that copied only promised its text. Also when there is no text, or too much of it.
func ClipGet() ([]uint16, uint32, error) {
	runtime.LockOSThread() // an open clipboard belongs to the thread
	defer runtime.UnlockOSThread()
	if err := open(); err != nil {
		return nil, 0, err
	}
	defer procCloseClipboard.Call()
	n := ClipSequence()
	if r, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText); r == 0 {
		return []uint16{}, n, nil // no text on the clipboard: an empty answer
	}
	u, err := clipUnits(input.MaxClipUnits)
	return u, n, err
}

// clipUnits: the text of the clipboard, which is open now, at most most units of it.
func clipUnits(most int) ([]uint16, error) {
	h, _, e := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return nil, e
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		return nil, e
	}
	defer procGlobalUnlock.Call(h)
	sz, _, _ := procGlobalSize.Call(h)
	n := int(sz / 2)
	src := unsafe.Slice(globalPtr(p), n)
	end := 0
	for end < n && src[end] != 0 {
		end++
	}
	if end > most {
		return nil, ErrTooLong
	}
	return append([]uint16(nil), src[:end]...), nil
}

// globalPtr: GlobalLock's address as a pointer. The memory is Windows' (a
// global memory object), never Go's heap, so the garbage collector has
// nothing to move or keep alive there.
func globalPtr(p uintptr) *uint16 { return *(**uint16)(unsafe.Pointer(&p)) }

// ClipSequence: the window station's clipboard sequence number, 0 when the
// caller may not read it. It opens nothing and reads no content: the worker
// (in the console session's winsta0, the helper's station) uses it only to
// tell whether the clipboard changed after the technician's Ctrl+C or Ctrl+X
// went in.
func ClipSequence() uint32 {
	r, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(r)
}
