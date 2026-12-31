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

	// What changed (changes). shown: the name of the last picture handed out of this duplication, 0 = none, or
	// something came since of which nobody knows what it changed. info, move, dirty and need are fields and no
	// locals because Windows writes into them: a field of this object does not move.
	shown  uint64
	info   winabi.DXGI_OUTDUPL_FRAME_INFO
	move   []winabi.DXGI_OUTDUPL_MOVE_RECT
	dirty  []winabi.RECT
	need   uint32
	box    winabi.D3D11_BOX
	parts  []media.Rect
	copied bool // the staging texture holds the picture named shown

	// The whole picture again (again.go), only where the picture is read from the staging texture. keep is a copy
	// of the last picture that stays in the chip's own memory: it costs the processor nothing, and at rest there
	// is no frame of Windows' to read.
	again  again
	keep   *winabi.Obj
	noKeep string // why there is none, "" = not tried or there; then every picture is fetched whole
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
	d.fresh, d.shown, d.copied = true, 0, false
	d.again, d.noKeep = again{}, ""
	d.target = keptTarget(d.target, d.outName)
	return nil
}

// changes asks Windows which parts of the held frame are not as in the frame before it: where a moved area
// went to, and the dirty rectangles. Frames that this program did not fetch are in them too: Windows adds them
// up. known false: it did not say, so everything may have changed.
func (d *dxgi) changes(w, h int) (known bool) {
	d.parts = d.parts[:0]
	size := d.info.TotalMetadataBufferSize
	// Rotated: the rectangles are of the picture before it was turned. Such a screen is not handled at all.
	if d.shown == 0 || size == 0 || size > 1<<20 || d.desc.Rotation > 1 {
		return false
	}
	d.desk.at.Set("dxgi GetFrameMoveRects, GetFrameDirtyRects")
	const mv, dr = unsafe.Sizeof(winabi.DXGI_OUTDUPL_MOVE_RECT{}), unsafe.Sizeof(winabi.RECT{})
	if n := int(size/uint32(mv)) + 1; len(d.move) < n {
		d.move = make([]winabi.DXGI_OUTDUPL_MOVE_RECT, n)
	}
	if n := int(size/uint32(dr)) + 1; len(d.dirty) < n {
		d.dirty = make([]winabi.RECT, n)
	}
	r := d.dup.Call(winabi.IDXGIOutputDuplication_GetFrameMoveRects, uintptr(len(d.move))*mv, uintptr(unsafe.Pointer(&d.move[0])), uintptr(unsafe.Pointer(&d.need)))
	nm := int(d.need) / int(mv)
	if winabi.Check(r) != nil || nm > len(d.move) {
		return false
	}
	r = d.dup.Call(winabi.IDXGIOutputDuplication_GetFrameDirtyRects, uintptr(len(d.dirty))*dr, uintptr(unsafe.Pointer(&d.dirty[0])), uintptr(unsafe.Pointer(&d.need)))
	nd := int(d.need) / int(dr)
	if winabi.Check(r) != nil || nd > len(d.dirty) || nm+nd == 0 {
		return false
	}
	for _, m := range d.move[:nm] {
		d.part(m.DestinationRect, w, h)
	}
	for _, r := range d.dirty[:nd] {
		d.part(r, w, h)
	}
	return true
}

func (d *dxgi) part(r winabi.RECT, w, h int) {
	p := media.Rect{X0: max(0, int(r.Left)), Y0: max(0, int(r.Top)), X1: min(w, int(r.Right)), Y1: min(h, int(r.Bottom))}
	if p.X0 < p.X1 && p.Y0 < p.Y1 {
		d.parts = append(d.parts, p)
	}
}

// named gives the picture in hand its name, and says what changed since the last one handed out.
func (d *dxgi) named(known bool, st *Stats) {
	d.pic.Seq = seq.Add(1)
	if known {
		d.pic.Base, d.pic.Changed = d.shown, d.parts
		st.Parts++
		st.Rects += uint64(len(d.parts))
	} else {
		st.Wholes++
	}
	d.shown = d.pic.Seq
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
	winabi.Release(&d.keep)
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
		var res *winabi.Obj
		d.desk.at.Set("dxgi AcquireNextFrame")
		r := d.dup.Call(winabi.IDXGIOutputDuplication_AcquireNextFrame,
			uintptr(left/time.Millisecond), uintptr(unsafe.Pointer(&d.info)), uintptr(unsafe.Pointer(&res)))
		if hrIs(r, winabi.DXGI_ERROR_WAIT_TIMEOUT) {
			return d.atRest(st), nil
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
		if !keepFrame(d.fresh, d.info.LastPresentTime) {
			if d.info.TotalMetadataBufferSize != 0 {
				d.shown = 0 // it says that something changed all the same: the next picture is taken whole
			}
			// Only the pointer moved; the picture is the one already sent.
			winabi.Release(&res)
			d.release()
			if time.Now().After(deadline) {
				return d.atRest(st), nil
			}
			continue
		}
		d.desk.at.Set("dxgi reading the frame (map or copy)")
		known := d.changes(int(d.desc.ModeDesc.Width), int(d.desc.ModeDesc.Height))
		err := d.mapFrame(res, known)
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
		d.named(known, st)
		d.pic.Captured = time.Now()
		return &d.pic, nil
	}
}

// mapFrame makes the acquired frame readable and points d.pic at it. known: d.parts is all that changed.
func (d *dxgi) mapFrame(res *winabi.Obj, known bool) error {
	w, h := int(d.desc.ModeDesc.Width), int(d.desc.ModeDesc.Height)
	if d.desc.DesktopImageInSystemMemory != 0 {
		var mr winabi.DXGI_MAPPED_RECT
		r := d.dup.Call(winabi.IDXGIOutputDuplication_MapDesktopSurface, uintptr(unsafe.Pointer(&mr)))
		if winabi.Check(r) == nil && mr.PBits != nil && int(mr.Pitch) >= w*4 {
			d.mapped = 1
			d.pic = media.BGRA{W: w, H: h, Stride: int(mr.Pitch), Pix: unsafe.Slice(mr.PBits, int(mr.Pitch)*h), Entire: true}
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
		winabi.Release(&d.keep)
		d.noKeep = ""
		sd := winabi.D3D11_TEXTURE2D_DESC{
			Width: td.Width, Height: td.Height, MipLevels: 1, ArraySize: 1, Format: td.Format,
			SampleDesc: winabi.DXGI_SAMPLE_DESC{Count: 1}, Usage: winabi.D3D11_USAGE_STAGING,
			CPUAccessFlags: winabi.D3D11_CPU_ACCESS_READ,
		}
		d.desk.at.Set("d3d11 CreateTexture2D")
		if err := d.device.Do(winabi.ID3D11Device_CreateTexture2D, uintptr(unsafe.Pointer(&sd)), 0, uintptr(unsafe.Pointer(&d.staging))); err != nil {
			return fmt.Errorf("CreateTexture2D(staging): %w", err)
		}
		d.stagingW, d.stagingH, d.copied = td.Width, td.Height, false
	}
	now := time.Now()
	entire := !known || !d.copied || d.again.due(now) || !d.kept(td, tex)
	if entire {
		d.desk.at.Set("d3d11 CopyResource")
		d.ctx.Call(winabi.ID3D11DeviceContext_CopyResource, uintptr(unsafe.Pointer(d.staging)), uintptr(unsafe.Pointer(tex))) // returns nothing
		d.again.gotWhole(now)
	} else {
		d.desk.at.Set("d3d11 CopySubresourceRegion")
		for _, p := range d.parts {
			d.box = winabi.D3D11_BOX{Left: uint32(p.X0), Top: uint32(p.Y0), Right: uint32(p.X1), Bottom: uint32(p.Y1), Back: 1}
			d.ctx.Call(winabi.ID3D11DeviceContext_CopySubresourceRegion, uintptr(unsafe.Pointer(d.staging)), 0, uintptr(p.X0), uintptr(p.Y0), 0,
				uintptr(unsafe.Pointer(tex)), 0, uintptr(unsafe.Pointer(&d.box))) // returns nothing
		}
		d.again.gotPart(now)
	}
	d.copied = true
	return d.mapStaging(entire)
}

// kept puts the frame into keep. false: there is no keep, so the frame must be fetched whole.
func (d *dxgi) kept(td winabi.D3D11_TEXTURE2D_DESC, tex *winabi.Obj) bool {
	if d.keep == nil && d.noKeep == "" {
		kd := winabi.D3D11_TEXTURE2D_DESC{
			Width: td.Width, Height: td.Height, MipLevels: 1, ArraySize: 1, Format: td.Format,
			SampleDesc: winabi.DXGI_SAMPLE_DESC{Count: 1}, BindFlags: winabi.D3D11_BIND_SHADER_RESOURCE, // usage 0: the chip's own memory
		}
		d.desk.at.Set("d3d11 CreateTexture2D")
		if err := d.device.Do(winabi.ID3D11Device_CreateTexture2D, uintptr(unsafe.Pointer(&kd)), 0, uintptr(unsafe.Pointer(&d.keep))); err != nil {
			d.noKeep = err.Error()
		}
	}
	if d.keep == nil {
		return false
	}
	d.desk.at.Set("d3d11 CopyResource (in the chip)")
	d.ctx.Call(winabi.ID3D11DeviceContext_CopyResource, uintptr(unsafe.Pointer(d.keep)), uintptr(unsafe.Pointer(tex))) // returns nothing
	return true
}

// atRest: nothing new came. When parts of the last picture are all that was fetched, it is handed out once more,
// whole, with nothing in Changed; nil otherwise. No frame of Windows' is held here.
func (d *dxgi) atRest(st *Stats) *media.BGRA {
	now := time.Now()
	if d.shown == 0 || d.keep == nil || d.staging == nil || !d.again.rest(now) {
		return nil
	}
	d.again.gotWhole(now) // once, also when it fails
	d.desk.at.Set("d3d11 CopyResource (at rest)")
	d.ctx.Call(winabi.ID3D11DeviceContext_CopyResource, uintptr(unsafe.Pointer(d.staging)), uintptr(unsafe.Pointer(d.keep))) // returns nothing
	if err := d.mapStaging(true); err != nil {
		st.LastError = "the whole picture at rest: " + err.Error()
		return nil
	}
	d.pic.Seq, d.pic.Base, d.pic.Captured = seq.Add(1), d.shown, now
	d.shown = d.pic.Seq
	st.Again++
	return &d.pic
}

// mapStaging points d.pic at the staging texture. entire: all of it was fetched from the last picture.
func (d *dxgi) mapStaging(entire bool) error {
	w, h := int(d.stagingW), int(d.stagingH)
	var ms winabi.D3D11_MAPPED_SUBRESOURCE
	d.desk.at.Set("d3d11 Map")
	if err := d.ctx.Do(winabi.ID3D11DeviceContext_Map, uintptr(unsafe.Pointer(d.staging)), 0, winabi.D3D11_MAP_READ, 0, uintptr(unsafe.Pointer(&ms))); err != nil {
		return fmt.Errorf("Map(staging): %w", err)
	}
	if ms.PData == nil || int(ms.RowPitch) < w*4 {
		d.ctx.Call(winabi.ID3D11DeviceContext_Unmap, uintptr(unsafe.Pointer(d.staging)), 0)
		return errors.New("Map(staging) gave no usable memory")
	}
	d.mapped = 2
	d.pic = media.BGRA{W: w, H: h, Stride: int(ms.RowPitch), Pix: unsafe.Slice(ms.PData, int(ms.RowPitch)*h), Entire: entire}
	return nil
}
