// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"fmt"
	"syscall"
	"unsafe"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

const (
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	smCMonitors       = 80
	// DXGI_MODE_ROTATION_IDENTITY: anything above it is a turned screen, whose
	// picture this capture does not turn back (Stats.Rotation).
	rotationIdentity = 1
)

// screenMetrics: how many monitors Windows counts and the rectangle of all of
// them together. A change of any of the five numbers is the cheap sign that
// the screens must be listed again.
func screenMetrics() [5]int32 {
	var m [5]int32
	for i, k := range [5]uintptr{smCMonitors, smXVirtualScreen, smYVirtualScreen, smCXVirtualScreen, smCYVirtualScreen} {
		r, _, _ := procGetSystemMetrics.Call(k)
		m[i] = int32(r)
	}
	return m
}

// enumOutputs lists every screen attached to the desktop, in the order the
// capture itself walks them (adapter by adapter), with a factory of its own
// that is released before it returns: a factory made earlier does not see
// screens that came later. at: the thread's mark, set before every call.
func enumOutputs(at *doing.Mark) ([]Found, error) {
	at.Set("loading dxgi.dll")
	if err := dxgiDLL.Load(); err != nil {
		return nil, err
	}
	var factory *winabi.Obj
	at.Set("dxgi CreateDXGIFactory1 (listing the screens)")
	r, _, _ := procCreateDXGIFactory1.Call(uintptr(unsafe.Pointer(&winabi.IID_IDXGIFactory1)), uintptr(unsafe.Pointer(&factory)))
	if err := winabi.Check(r); err != nil {
		return nil, fmt.Errorf("CreateDXGIFactory1: %w", err)
	}
	defer winabi.Release(&factory)
	var found []Found
	for ai := uintptr(0); ai < 16; ai++ {
		var a *winabi.Obj
		at.Set("dxgi EnumAdapters1 (listing the screens)")
		r := factory.Call(winabi.IDXGIFactory1_EnumAdapters1, ai, uintptr(unsafe.Pointer(&a)))
		if winabi.Check(r) != nil {
			break
		}
		for oi := uintptr(0); oi < 32; oi++ {
			var o *winabi.Obj
			at.Set("dxgi EnumOutputs (listing the screens)")
			r := a.Call(winabi.IDXGIAdapter_EnumOutputs, oi, uintptr(unsafe.Pointer(&o)))
			if winabi.Check(r) != nil {
				break
			}
			var od winabi.DXGI_OUTPUT_DESC
			if o.Do(winabi.IDXGIOutput_GetDesc, uintptr(unsafe.Pointer(&od))) == nil && od.AttachedToDesktop != 0 {
				c := od.DesktopCoordinates
				found = append(found, Found{
					Name: syscall.UTF16ToString(od.DeviceName[:]),
					X:    c.Left, Y: c.Top, W: c.Right - c.Left, H: c.Bottom - c.Top,
					Rotated: od.Rotation > rotationIdentity,
				})
			}
			winabi.Release(&o)
		}
		winabi.Release(&a)
	}
	return found, nil
}
