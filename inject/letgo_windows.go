// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

import (
	"runtime"
	"unsafe"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

var procGetAsyncKeyState = user32.NewProc("GetAsyncKeyState")

// LetGo lets go of every mouse button and of Ctrl, Shift, Alt and Win, those that are down, on the desktop that
// has the input now. For a process that does nothing else: its thread stays on that desktop.
func LetGo() (n int, err error) {
	runtime.LockOSThread()
	h, _, err := openInput(winabi.GENERIC_ALL)
	if err != nil {
		return 0, err
	}
	if r, _, e := procSetThreadDesktop.Call(h); r == 0 {
		return 0, e
	}
	return input.LetGoOf(windowsKeyboard{})
}

type windowsKeyboard struct{}

func (windowsKeyboard) Down(vk int) bool {
	r, _, _ := procGetAsyncKeyState.Call(uintptr(vk))
	return r&0x8000 != 0
}

func (windowsKeyboard) Nothing() error {
	for _, flags := range []uint32{0, keyUp} {
		in := keyInput(0, flags)
		(*winabi.KEYBDINPUT)(unsafe.Pointer(&in.Mi)).WVk = 0xE8 // Windows gives this number to no key
		if err := sendOne(in); err != nil {
			return err
		}
	}
	return nil
}

func (windowsKeyboard) Up(k input.HeldKey) error {
	if k.Button != 0 {
		return sendOne(mouse(k.Button, int32(k.Data), 0, 0))
	}
	flags := uint32(keyScancode | keyUp)
	if k.Ext {
		flags |= keyExtended
	}
	return sendOne(keyInput(k.Scan, flags))
}

func sendOne(in winabi.INPUT) error {
	if n, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in)); n != 1 {
		return err
	}
	return nil
}
