// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package awake

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	procSetThreadExecutionState = kernel32.NewProc("SetThreadExecutionState")
	procPowerCreateRequest      = kernel32.NewProc("PowerCreateRequest")
	procPowerSetRequest         = kernel32.NewProc("PowerSetRequest")
	procPowerSettingRegister    = windows.NewLazySystemDLL("powrprof.dll").NewProc("PowerSettingRegisterNotification")
)

// GUID_CONSOLE_DISPLAY_STATE: 0 off, 1 on, 2 dimmed.
var consoleDisplayState = windows.GUID{Data1: 0x6fe69556, Data2: 0x704a, Data3: 0x47a0, Data4: [8]byte{0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47}}

// powerSetting is POWERBROADCAST_SETTING with a DWORD in it.
type powerSetting struct {
	Setting windows.GUID
	Length  uint32
	Data    uint32
}

// subscriber is DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS.
type subscriber struct{ callback, context uintptr }

type windowsDisplay struct {
	now    atomic.Int32
	sub    subscriber // Windows reads it while the process lives
	handle uintptr
}

var (
	theDisplay windowsDisplay
	subscribe  sync.Once
)

// system: Windows says the display's state at once and at every change, for the life of the process.
func system() display {
	subscribe.Do(func() {
		theDisplay.now.Store(int32(Unknown))
		if procPowerSettingRegister.Find() != nil {
			return
		}
		const deviceNotifyCallback = 2
		theDisplay.sub.callback = windows.NewCallback(func(_, _ uintptr, s *powerSetting) uintptr {
			if s != nil && s.Setting == consoleDisplayState && s.Length >= 4 {
				theDisplay.now.Store(int32(s.Data))
			}
			return 0
		})
		procPowerSettingRegister.Call(uintptr(unsafe.Pointer(&consoleDisplayState)), deviceNotifyCallback,
			uintptr(unsafe.Pointer(&theDisplay.sub)), uintptr(unsafe.Pointer(&theDisplay.handle)))
	})
	return &theDisplay
}

func (d *windowsDisplay) state() State { return State(d.now.Load()) }

// wake: ES_DISPLAY_REQUIRED once, without ES_CONTINUOUS. With it Windows does not switch on a display that
// is off, and neither does a power request (both tried on Windows 11).
func (d *windowsDisplay) wake() error {
	const displayRequired = 0x00000002
	if r, _, err := procSetThreadExecutionState.Call(displayRequired); r == 0 {
		return fmt.Errorf("SetThreadExecutionState: %w", err)
	}
	return nil
}

// reasonContext is REASON_CONTEXT with a simple string.
type reasonContext struct {
	version, flags uint32
	reason         *uint16
	_              [2]uintptr
}

// keepOn: a power request belongs to the process, not to a thread, `powercfg /requests` names it with its
// reason, and it ends with its handle, so also with the process.
func (d *windowsDisplay) keepOn() (func(), error) {
	const simpleString, displayRequired = 1, 0
	reason, err := windows.UTF16PtrFromString("ProxyLink: a technician is connected")
	if err != nil {
		return nil, err
	}
	c := reasonContext{flags: simpleString, reason: reason}
	r, _, err := procPowerCreateRequest.Call(uintptr(unsafe.Pointer(&c)))
	runtime.KeepAlive(reason)
	h := windows.Handle(r)
	if h == 0 || h == windows.InvalidHandle {
		return nil, fmt.Errorf("PowerCreateRequest: %w", err)
	}
	if r, _, err := procPowerSetRequest.Call(uintptr(h), displayRequired); r == 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("PowerSetRequest: %w", err)
	}
	return func() { windows.CloseHandle(h) }, nil
}
