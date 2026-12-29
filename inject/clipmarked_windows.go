// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input && support

package inject

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The support program's put. The PC is a stranger's, and what a technician pastes may be a password: Windows
// is told not to keep the text in the clipboard's history (Win+V) and not to send it to the person's other
// devices. The first format alone says both, to Windows and to programs that watch the clipboard; the other
// two say each by its own name, as a DWORD of 0.
// https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats
var clipMarks = []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"}

var procRegisterClipboardFormat = user32.NewProc("RegisterClipboardFormatW")

// ClipPutMarked is ClipPut with the marks. They are put before the text, and without all of them there is no
// text. All that can be refused beforehand is asked for before the clipboard is emptied, so a refusal there
// leaves the person's copy. After it the clipboard holds all four or nothing.
func ClipPutMarked(units []uint16) error {
	if len(units) == 0 || len(units) > input.MaxClipUnits {
		return ErrTooLong
	}
	type block struct{ format, h uintptr }
	var blocks []block
	defer func() {
		for _, b := range blocks { // those Windows did not take
			procGlobalFree.Call(b.h)
		}
	}()
	for _, name := range clipMarks {
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		f, _, e := procRegisterClipboardFormat.Call(uintptr(unsafe.Pointer(p)))
		if f == 0 {
			return fmt.Errorf("the clipboard format %s: %w", name, e)
		}
		h, err := global([]uint16{0}) // with its closing 0: four bytes
		if err != nil {
			return err
		}
		blocks = append(blocks, block{f, h})
	}
	h, err := global(units)
	if err != nil {
		return err
	}
	blocks = append(blocks, block{cfUnicodeText, h}) // the text last

	if err := open(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	if r, _, e := procEmptyClipboard.Call(); r == 0 {
		return fmt.Errorf("empty the clipboard: %w", e)
	}
	for len(blocks) > 0 {
		if r, _, e := procSetClipboardData.Call(blocks[0].format, blocks[0].h); r == 0 {
			procEmptyClipboard.Call()
			return fmt.Errorf("set the clipboard: %w", e)
		}
		blocks = blocks[1:] // it is Windows' now
	}
	return nil
}

// global: units and a closing 0 in memory that Windows can take.
func global(units []uint16) (uintptr, error) {
	h, _, e := procGlobalAlloc.Call(gmemMoveable, uintptr(2*len(units)+2))
	if h == 0 {
		return 0, e
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return 0, e
	}
	dst := unsafe.Slice(globalPtr(p), len(units)+1)
	copy(dst, units)
	dst[len(units)] = 0
	procGlobalUnlock.Call(h)
	return h, nil
}
