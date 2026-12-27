// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

var (
	dxgiDLL                = windows.NewLazySystemDLL("dxgi.dll")
	d3d11DLL               = windows.NewLazySystemDLL("d3d11.dll")
	procCreateDXGIFactory1 = dxgiDLL.NewProc("CreateDXGIFactory1")
	procD3D11CreateDevice  = d3d11DLL.NewProc("D3D11CreateDevice")
)

// dxgi is the Desktop Duplication path.
//
// How the device is found: every adapter of a fresh DXGI factory is asked for
// its outputs, the output attached to the desktop at origin (0,0) is taken
// (else the first attached one), and the Direct3D 11 device is created ON THAT
// ADAPTER (driver type "unknown", as Direct3D requires when an adapter is
// given). This is the sequence a test ran with success on a
// no-GPU VM, where the only adapter is the Microsoft Basic Render Driver. It
// replaces "try hardware, then WARP": an output can only be duplicated by a
// device of the adapter that owns it, so asking the adapters is the same
// thing without guessing.
//
// A frame is held (and its memory stays mapped) from one next() to the
// following one: the picture handed out is Windows' own memory, not a copy.
type dxgi struct {
	desk *follower

	factory, adapter, output, device, ctx, dup *winabi.Obj
	desc                                       winabi.DXGI_OUTDUPL_DESC

	staging            *winabi.Obj
	stagingW, stagingH uint32

	// target: Windows' name of the screen to show ("" = the one at the
	// desktop's origin, else the first). outName, outRect: the one shown.
	target  string
	outName string
	outRect rect

	holding bool // AcquireNextFrame succeeded and ReleaseFrame is owed
	fresh   bool // built and no picture handed out yet (keepFrame)
	mapped  int  // 0 nothing, 1 MapDesktopSurface, 2 staging texture Map
	pic     media.BGRA
}

func openDXGI(desk *follower, st *Stats, target string) (*dxgi, error) {
	d := &dxgi{desk: desk, target: target}
	if err := d.build(st); err != nil {
		d.teardown()
		return nil, err
	}
	return d, nil
}

func (d *dxgi) name() string { return "dxgi" }

func (d *dxgi) shows() (string, rect) { return d.outName, d.outRect }

// retarget: show another screen (by Windows' name; "" = the main one). The
// duplication is built again from nothing.
func (d *dxgi) retarget(name string, _ rect, st *Stats) error {
	d.target = name
	return d.rebuild(st, "another screen is shown")
}

func hrIs(r uintptr, code uint32) bool { return uint32(r) == code }

// build creates factory, device and duplication from nothing.
func (d *dxgi) build(st *Stats) error {
	d.desk.at.Set("loading dxgi.dll")
	if err := dxgiDLL.Load(); err != nil {
		return err
	}
	d.desk.at.Set("loading d3d11.dll")
	if err := d3d11DLL.Load(); err != nil {
		return err
	}
	d.desk.at.Set("dxgi CreateDXGIFactory1")
	r, _, _ := procCreateDXGIFactory1.Call(uintptr(unsafe.Pointer(&winabi.IID_IDXGIFactory1)), uintptr(unsafe.Pointer(&d.factory)))
	if err := winabi.Check(r); err != nil {
		return fmt.Errorf("CreateDXGIFactory1: %w", err)
	}
	// Choose adapter and output: the one named d.target when it is attached,
	// else the one at the desktop's origin, else the first attached one.
	type cand struct {
		a, o *winabi.Obj
		od   winabi.DXGI_OUTPUT_DESC
	}
	var first, zero, tgt cand
	drop := func(c *cand) {
		winabi.Release(&c.a)
		winabi.Release(&c.o)
	}
	done := false
	for ai := uintptr(0); !done; ai++ {
		var a *winabi.Obj
		d.desk.at.Set("dxgi EnumAdapters1")
		r := d.factory.Call(winabi.IDXGIFactory1_EnumAdapters1, ai, uintptr(unsafe.Pointer(&a)))
		if hrIs(r, winabi.DXGI_ERROR_NOT_FOUND) {
			break
		}
		if err := winabi.Check(r); err != nil {
			drop(&first)
			drop(&zero)
			drop(&tgt)
			return fmt.Errorf("EnumAdapters1(%d): %w", ai, err)
		}
		for oi := uintptr(0); ; oi++ {
			var o *winabi.Obj
			d.desk.at.Set("dxgi EnumOutputs")
			r := a.Call(winabi.IDXGIAdapter_EnumOutputs, oi, uintptr(unsafe.Pointer(&o)))
			if winabi.Check(r) != nil { // DXGI_ERROR_NOT_FOUND ends the list; any other failure ends this adapter too
				break
			}
			var od winabi.DXGI_OUTPUT_DESC
			if o.Do(winabi.IDXGIOutput_GetDesc, uintptr(unsafe.Pointer(&od))) != nil || od.AttachedToDesktop == 0 {
				winabi.Release(&o)
				continue
			}
			take := func(c *cand) {
				a.Call(winabi.IUnknown_AddRef)
				o.Call(winabi.IUnknown_AddRef)
				*c = cand{a, o, od}
			}
			if d.target != "" && tgt.o == nil && syscall.UTF16ToString(od.DeviceName[:]) == d.target {
				take(&tgt)
				done = true
			}
			if zero.o == nil && od.DesktopCoordinates.Left == 0 && od.DesktopCoordinates.Top == 0 {
				take(&zero)
				if d.target == "" {
					done = true
				}
			}
			if first.o == nil {
				take(&first)
			}
			winabi.Release(&o)
			if done {
				break
			}
		}
		winabi.Release(&a)
	}
	pick := &first
	if tgt.o != nil {
		pick = &tgt
	} else if zero.o != nil {
		pick = &zero
	}
	if pick.o == nil {
		return errors.New("no display output is attached to the desktop on any adapter")
	}
	d.adapter, d.output = pick.a, pick.o
	pick.a, pick.o = nil, nil
	d.outName = syscall.UTF16ToString(pick.od.DeviceName[:])
	c := pick.od.DesktopCoordinates
	d.outRect = rect{c.Left, c.Top, c.Right - c.Left, c.Bottom - c.Top}
	drop(&first)
	drop(&zero)
	drop(&tgt)

	var ad winabi.DXGI_ADAPTER_DESC
	if d.adapter.Do(winabi.IDXGIAdapter_GetDesc, uintptr(unsafe.Pointer(&ad))) == nil {
		st.Adapter = syscall.UTF16ToString(ad.Description[:])
	}

	d.desk.at.Set("D3D11CreateDevice")
	r, _, _ = procD3D11CreateDevice.Call(
		uintptr(unsafe.Pointer(d.adapter)), winabi.D3D_DRIVER_TYPE_UNKNOWN, 0, 0,
		0, 0, winabi.D3D11_SDK_VERSION,
		uintptr(unsafe.Pointer(&d.device)), 0, uintptr(unsafe.Pointer(&d.ctx)))
	if err := winabi.Check(r); err != nil {
		return fmt.Errorf("D3D11CreateDevice on %q: %w", st.Adapter, err)
	}
	out1, err := d.output.QueryInterface(&winabi.IID_IDXGIOutput1)
	if err != nil {
		return fmt.Errorf("IDXGIOutput1 (Windows 8 or later is needed): %w", err)
	}
	d.desk.at.Set("dxgi DuplicateOutput")
	r = out1.Call(winabi.IDXGIOutput1_DuplicateOutput, uintptr(unsafe.Pointer(d.device)), uintptr(unsafe.Pointer(&d.dup)))
	winabi.Release(&out1)
	if err := winabi.Check(r); err != nil {
		// E_ACCESSDENIED here means the thread is not on the input desktop
		// or the process may not see it.
		return fmt.Errorf("DuplicateOutput: %w", err)
	}
	d.dup.Call(winabi.IDXGIOutputDuplication_GetDesc, uintptr(unsafe.Pointer(&d.desc))) // returns nothing
	if d.desc.ModeDesc.Format != winabi.DXGI_FORMAT_B8G8R8A8_UNORM {
		return fmt.Errorf("desktop format %d is not BGRA", d.desc.ModeDesc.Format)
	}
	st.InSystemMemory = d.desc.DesktopImageInSystemMemory != 0
	st.Rotation = d.desc.Rotation
	d.fresh = true
	return nil
}

// release gives the held frame back to Windows.
func (d *dxgi) release() {
	d.desk.at.Set("dxgi Unmap, ReleaseFrame")
	switch d.mapped {
	case 1:
		d.dup.Call(winabi.IDXGIOutputDuplication_UnMapDesktopSurface)
	case 2:
		d.ctx.Call(winabi.ID3D11DeviceContext_Unmap, uintptr(unsafe.Pointer(d.staging)), 0)
	}
	d.mapped = 0
	if d.holding {
		d.dup.Call(winabi.IDXGIOutputDuplication_ReleaseFrame)
		d.holding = false
	}
	d.pic.Pix = nil
}

func (d *dxgi) teardown() {
	if d.dup != nil {
		d.release()
	}
	d.desk.at.Set("dxgi release of the duplication and its device")
	d.mapped, d.holding = 0, false
	winabi.Release(&d.staging)
	winabi.Release(&d.dup)
	winabi.Release(&d.ctx)
	winabi.Release(&d.device)
	winabi.Release(&d.output)
	winabi.Release(&d.adapter)
	winabi.Release(&d.factory)
}

func (d *dxgi) close() { d.teardown() }

// rebuild tears everything down, puts the thread on the input desktop and
// builds again, a bounded number of times. Each attempt is counted.
func (d *dxgi) rebuild(st *Stats, why string) error {
	st.Reinits++
	st.LastError = why
	err := reopen(d.desk.ending.Load, func() error {
		d.teardown()
		if _, derr := d.desk.follow(true); derr != nil {
			st.LastError = derr.Error()
		}
		err := d.build(st)
		if err != nil {
			st.ReinitFailures++
			st.LastError = err.Error()
		}
		return err
	})
	if err == nil {
		return nil
	}
	d.teardown()
	return fmt.Errorf("desktop duplication could not be rebuilt after %s: %w", why, err)
}

func (d *dxgi) next(timeout time.Duration, st *Stats) (*media.BGRA, error) {
	deadline := time.Now().Add(timeout)
	if d.dup != nil {
		d.release()
	}
	// A desktop switch does not always end the duplication with an error at
	// once; look at the input desktop ourselves.
	if changed, err := d.desk.follow(false); err != nil {
		st.LastError = err.Error()
	} else if changed || d.dup == nil {
		if err := d.rebuild(st, "the input desktop changed"); err != nil {
			return nil, err
		}
	}
	for {
		left := time.Until(deadline)
		if left < time.Millisecond {
			left = time.Millisecond
		}
		var info winabi.DXGI_OUTDUPL_FRAME_INFO
		var res *winabi.Obj
		d.desk.at.Set("dxgi AcquireNextFrame")
		r := d.dup.Call(winabi.IDXGIOutputDuplication_AcquireNextFrame,
			uintptr(left/time.Millisecond), uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&res)))
		if hrIs(r, winabi.DXGI_ERROR_WAIT_TIMEOUT) {
			return nil, nil
		}
		if err := winabi.Check(r); err != nil {
			// DXGI_ERROR_ACCESS_LOST (desktop switch, mode change),
			// E_ACCESSDENIED, device removed, session disconnected: one cure.
			if err := d.rebuild(st, "AcquireNextFrame: "+err.Error()); err != nil {
				return nil, err
			}
			if time.Now().After(deadline) {
				return nil, nil
			}
			continue
		}
		d.holding = true
		if !keepFrame(d.fresh, info.LastPresentTime) {
			// Only the pointer moved; the picture is the one already sent.
			winabi.Release(&res)
			d.release()
			if time.Now().After(deadline) {
				return nil, nil
			}
			continue
		}
		d.desk.at.Set("dxgi reading the frame (map or copy)")
		err := d.mapFrame(res)
		winabi.Release(&res)
		if err != nil {
			d.release()
			if err := d.rebuild(st, err.Error()); err != nil {
				return nil, err
			}
			if time.Now().After(deadline) {
				return nil, nil
			}
			continue
		}
		d.fresh = false
		d.pic.Captured = time.Now()
		return &d.pic, nil
	}
}

// mapFrame makes the acquired frame readable and points d.pic at it.
func (d *dxgi) mapFrame(res *winabi.Obj) error {
	w, h := int(d.desc.ModeDesc.Width), int(d.desc.ModeDesc.Height)
	if d.desc.DesktopImageInSystemMemory != 0 {
		var mr winabi.DXGI_MAPPED_RECT
		r := d.dup.Call(winabi.IDXGIOutputDuplication_MapDesktopSurface, uintptr(unsafe.Pointer(&mr)))
		if winabi.Check(r) == nil && mr.PBits != nil && int(mr.Pitch) >= w*4 {
			d.mapped = 1
			d.pic = media.BGRA{W: w, H: h, Stride: int(mr.Pitch), Pix: unsafe.Slice(mr.PBits, int(mr.Pitch)*h)}
			return nil
		}
		// Fall through to the copy: some drivers say "in system memory" and
		// still refuse the map (DXGI_ERROR_UNSUPPORTED).
	}
	tex, err := res.QueryInterface(&winabi.IID_ID3D11Texture2D)
	if err != nil {
		return fmt.Errorf("frame is not a texture: %w", err)
	}
	defer winabi.Release(&tex)
	var td winabi.D3D11_TEXTURE2D_DESC
	tex.Call(winabi.ID3D11Texture2D_GetDesc, uintptr(unsafe.Pointer(&td))) // returns nothing
	if td.Format != winabi.DXGI_FORMAT_B8G8R8A8_UNORM {
		return fmt.Errorf("frame format %d is not BGRA", td.Format)
	}
	if d.staging == nil || d.stagingW != td.Width || d.stagingH != td.Height {
		winabi.Release(&d.staging)
		sd := winabi.D3D11_TEXTURE2D_DESC{
			Width: td.Width, Height: td.Height, MipLevels: 1, ArraySize: 1, Format: td.Format,
			SampleDesc: winabi.DXGI_SAMPLE_DESC{Count: 1}, Usage: winabi.D3D11_USAGE_STAGING,
			CPUAccessFlags: winabi.D3D11_CPU_ACCESS_READ,
		}
		d.desk.at.Set("d3d11 CreateTexture2D")
		if err := d.device.Do(winabi.ID3D11Device_CreateTexture2D, uintptr(unsafe.Pointer(&sd)), 0, uintptr(unsafe.Pointer(&d.staging))); err != nil {
			return fmt.Errorf("CreateTexture2D(staging): %w", err)
		}
		d.stagingW, d.stagingH = td.Width, td.Height
	}
	d.desk.at.Set("d3d11 CopyResource")
	d.ctx.Call(winabi.ID3D11DeviceContext_CopyResource, uintptr(unsafe.Pointer(d.staging)), uintptr(unsafe.Pointer(tex))) // returns nothing
	var ms winabi.D3D11_MAPPED_SUBRESOURCE
	d.desk.at.Set("d3d11 Map")
	if err := d.ctx.Do(winabi.ID3D11DeviceContext_Map, uintptr(unsafe.Pointer(d.staging)), 0, winabi.D3D11_MAP_READ, 0, uintptr(unsafe.Pointer(&ms))); err != nil {
		return fmt.Errorf("Map(staging): %w", err)
	}
	if ms.PData == nil || int(ms.RowPitch) < int(td.Width)*4 {
		d.ctx.Call(winabi.ID3D11DeviceContext_Unmap, uintptr(unsafe.Pointer(d.staging)), 0)
		return errors.New("Map(staging) gave no usable memory")
	}
	d.mapped = 2
	d.pic = media.BGRA{W: int(td.Width), H: int(td.Height), Stride: int(ms.RowPitch),
		Pix: unsafe.Slice(ms.PData, int(ms.RowPitch)*int(td.Height))}
	return nil
}
