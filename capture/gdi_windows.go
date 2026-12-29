// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"bytes"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

var (
	gdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procBitBlt             = gdi32.NewProc("BitBlt")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	procGdiFlush           = gdi32.NewProc("GdiFlush")
)

// gdi is the fallback path: BitBlt of the primary screen into a 32-bit
// top-down DIB section, on the input desktop. It works wherever a desktop
// exists; a test measured about 27 grabs a second at 1080p on the no-GPU
// VM (with another program), so it cannot reach 30 frames a second there.
//
// Two DIB sections alternate. A grab goes into the one NOT handed out last and
// is compared with the other (a plain memory compare, which stops at the first
// difference), so "nothing changed" costs one grab and one compare and no copy.
type gdi struct {
	desk *follower

	screenDC, memDC uintptr
	oldBmp          uintptr
	bmp             [2]uintptr
	bits            [2][]byte
	w, h            int
	// The screen to copy: its name and rectangle on the desktop. No name: the
	// main screen, at the size Windows says it has now.
	tname    string
	tx, ty   int32
	tw, th   int32
	cur      int // index handed out last
	have     bool
	lastGrab time.Time
	pic      media.BGRA
}

// minGrabGap keeps the fallback from spinning a core on a static screen.
const minGrabGap = 15 * time.Millisecond

func openGDI(desk *follower, st *Stats, name string, r rect) (*gdi, error) {
	g := &gdi{desk: desk}
	if name != "" {
		g.tname, g.tx, g.ty, g.tw, g.th = name, r.x, r.y, r.w, r.h
	}
	if err := g.build(); err != nil {
		g.teardown()
		return nil, err
	}
	return g, nil
}

func (g *gdi) name() string { return "gdi" }

func (g *gdi) shows() (string, rect) {
	return g.tname, rect{g.tx, g.ty, int32(g.w), int32(g.h)}
}

// retarget: copy another screen's rectangle ("" = the main screen).
func (g *gdi) retarget(name string, r rect, st *Stats) error {
	g.tname, g.tx, g.ty, g.tw, g.th = "", 0, 0, 0, 0
	if name != "" {
		g.tname, g.tx, g.ty, g.tw, g.th = name, r.x, r.y, r.w, r.h
	}
	return g.rebuild(st, "another screen is shown")
}

// size: the size to copy now.
func (g *gdi) size() (int, int) {
	if g.tname != "" {
		return int(g.tw), int(g.th)
	}
	return screenSize()
}

func screenSize() (int, int) {
	w, _, _ := procGetSystemMetrics.Call(winabi.SM_CXSCREEN)
	h, _, _ := procGetSystemMetrics.Call(winabi.SM_CYSCREEN)
	return int(int32(w)), int(int32(h))
}

func (g *gdi) build() error {
	g.w, g.h = g.size()
	if g.w <= 0 || g.h <= 0 {
		return errors.New("gdi: the screen has no size")
	}
	// GetDC(NULL): the screen of the desktop this thread is attached to.
	var e error
	g.desk.at.Set("gdi GetDC")
	if g.screenDC, _, e = procGetDC.Call(0); g.screenDC == 0 {
		return fmt.Errorf("GetDC: %w", e)
	}
	g.desk.at.Set("gdi CreateCompatibleDC")
	if g.memDC, _, e = procCreateCompatibleDC.Call(g.screenDC); g.memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC: %w", e)
	}
	bi := winabi.BITMAPINFOHEADER{
		BiSize: uint32(unsafe.Sizeof(winabi.BITMAPINFOHEADER{})), BiWidth: int32(g.w), BiHeight: -int32(g.h), // negative: top-down
		BiPlanes: 1, BiBitCount: 32, BiCompression: winabi.BI_RGB,
	}
	for i := range g.bmp {
		var p *byte
		g.desk.at.Set("gdi CreateDIBSection")
		g.bmp[i], _, e = procCreateDIBSection.Call(g.screenDC, uintptr(unsafe.Pointer(&bi)), winabi.DIB_RGB_COLORS, uintptr(unsafe.Pointer(&p)), 0, 0)
		if g.bmp[i] == 0 || p == nil {
			return fmt.Errorf("CreateDIBSection %dx%d: %w", g.w, g.h, e)
		}
		g.bits[i] = unsafe.Slice(p, g.w*g.h*4)
	}
	g.have = false
	return nil
}

func (g *gdi) teardown() {
	g.desk.at.Set("gdi release")
	if g.memDC != 0 {
		if g.oldBmp != 0 {
			procSelectObject.Call(g.memDC, g.oldBmp)
			g.oldBmp = 0
		}
		procDeleteDC.Call(g.memDC)
		g.memDC = 0
	}
	for i := range g.bmp {
		if g.bmp[i] != 0 {
			procDeleteObject.Call(g.bmp[i])
			g.bmp[i] = 0
		}
		g.bits[i] = nil
	}
	if g.screenDC != 0 {
		procReleaseDC.Call(0, g.screenDC)
		g.screenDC = 0
	}
	g.pic.Pix = nil
}

func (g *gdi) close() { g.teardown() }

func (g *gdi) rebuild(st *Stats, why string) error {
	st.Reinits++
	st.LastError = why
	g.teardown()
	if _, err := g.desk.follow(true); err != nil {
		st.LastError = err.Error()
	}
	if err := g.build(); err != nil {
		st.ReinitFailures++
		st.LastError = err.Error()
		g.teardown()
		return err
	}
	return nil
}

func (g *gdi) grab(into int) bool {
	old, _, _ := procSelectObject.Call(g.memDC, g.bmp[into])
	if g.oldBmp == 0 {
		g.oldBmp = old
	}
	g.desk.at.Set("gdi BitBlt")
	r, _, _ := procBitBlt.Call(g.memDC, 0, 0, uintptr(g.w), uintptr(g.h), g.screenDC, uintptr(g.tx), uintptr(g.ty), winabi.SRCCOPY|winabi.CAPTUREBLT)
	procGdiFlush.Call() // the DIB's memory is read directly next
	return r != 0
}

func (g *gdi) next(timeout time.Duration, st *Stats) (*media.BGRA, error) {
	deadline := time.Now().Add(timeout)
	fails := 0
	for {
		if g.desk.ending.Load() {
			return nil, ErrEnding
		}
		if wait := minGrabGap - time.Since(g.lastGrab); wait > 0 {
			if time.Now().Add(wait).After(deadline) && g.have {
				time.Sleep(time.Until(deadline))
				return nil, nil
			}
			time.Sleep(wait)
		}
		changed, err := g.desk.follow(false)
		if err != nil {
			st.LastError = err.Error()
		}
		w, h := g.size()
		if changed || g.memDC == 0 || w != g.w || h != g.h {
			if err := g.rebuild(st, "the input desktop, the screen size or a failed grab"); err != nil {
				if fails++; fails >= reopenTries {
					return nil, err
				}
				time.Sleep(reopenSleep)
				continue
			}
		}
		into := 1 - g.cur
		g.lastGrab = time.Now()
		if !g.grab(into) {
			// BitBlt fails across a desktop switch; build again on the new
			// one (the top of the loop does it when memDC is gone).
			if fails++; fails >= reopenTries {
				return nil, errors.New("gdi: BitBlt keeps failing")
			}
			st.Reinits++
			st.LastError = "BitBlt failed"
			g.teardown()
			time.Sleep(reopenSleep)
			continue
		}
		if !g.have || !bytes.Equal(g.bits[into], g.bits[g.cur]) {
			p := media.BGRA{W: g.w, H: g.h, Stride: g.w * 4, Pix: g.bits[into], Captured: g.lastGrab, Seq: seq.Add(1)}
			if g.have { // both pictures are here: the rows that differ
				p.Base, p.Changed = g.pic.Seq, changedRows(g.pic.Changed[:0], g.bits[g.cur], g.bits[into], g.w, g.h)
			}
			g.cur, g.have, g.pic = into, true, p
			return &g.pic, nil
		}
		if !time.Now().Before(deadline) {
			return nil, nil
		}
	}
}
