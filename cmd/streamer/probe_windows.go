// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/enchost"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/mfh264"
	"github.com/proxylinkadmin/proxylink-stream/winproc"
)

var (
	probeUser32          = windows.NewLazySystemDLL("user32.dll")
	procGetProcessWinsta = probeUser32.NewProc("GetProcessWindowStation")
	procGetThreadDesktop = probeUser32.NewProc("GetThreadDesktop")
	procCreateWindowExW  = probeUser32.NewProc("CreateWindowExW")
	procDestroyWindow    = probeUser32.NewProc("DestroyWindow")
)

// probeChild is `encoder-host -probe`: the token-level probe (enchost/probe.go).
// Reaching this line at all is step 1: the Go runtime loads winmm.dll before
// main, winmm loads user32, and user32's initialisation is what ends a child
// with 0xC0000142 when its window station or desktop refuses it. Every
// later step says ok or the error; none reads a secret or writes a file.
func probeChild(lg *log.Logger, store string) int {
	runtime.LockOSThread() // GetThreadDesktop is per thread
	lg.Printf("probe: 1 main reached: the runtime loaded winmm and user32 (the window station and desktop let it in)")
	lg.Printf("probe: 2 token: %s", enchost.TokenReport())
	failed := false
	step := func(n int, what string, err error) {
		if err != nil {
			failed = true
			lg.Printf("probe: %d %s: FAILED: %v", n, what, err)
			return
		}
		lg.Printf("probe: %d %s: ok", n, what)
	}
	// 3 where it is
	ws, _, e := procGetProcessWinsta.Call()
	if ws == 0 {
		step(3, "window station", e)
	} else if n, err := winproc.ObjectName(windows.Handle(ws)); err != nil {
		step(3, "window station name", err)
	} else {
		lg.Printf("probe: 3 window station: %s", n)
	}
	dk, _, e := procGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	if dk == 0 {
		step(4, "desktop", e)
	} else if n, err := winproc.ObjectName(windows.Handle(dk)); err != nil {
		step(4, "desktop name", err)
	} else {
		lg.Printf("probe: 4 desktop: %s", n)
	}
	// 5 a named object in the session's BaseNamedObjects
	np, _ := windows.UTF16PtrFromString(fmt.Sprintf(`Local\pl839-probe-%d`, os.Getpid()))
	ev, err := windows.CreateEvent(nil, 1, 0, np)
	step(5, "named event in Local\\", err)
	if err == nil {
		windows.CloseHandle(ev)
	}
	// 6 a message-only window (Media Foundation and D3D may make hidden ones)
	cls, _ := windows.UTF16PtrFromString("STATIC")
	const hwndMessage = ^uintptr(2) // (HWND)-3
	hw, _, e := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, 0, 0)
	if hw == 0 {
		step(6, "message-only window", e)
	} else {
		procDestroyWindow.Call(hw)
		step(6, "message-only window", nil)
	}
	// 7 its own process by pid (a library that opens itself would fail here
	// when the process's DACL names only deny-only SIDs). Not a fail of the
	// probe: said only.
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid())); err != nil {
		lg.Printf("probe: 7 open its own process by pid: refused: %v", err)
	} else {
		windows.CloseHandle(h)
		lg.Printf("probe: 7 open its own process by pid: allowed")
	}
	// 8 the device key file: opened for reading and closed, NEVER read. What
	// the level stops, said as a fact (residual of A: allowed).
	if store != "" {
		kp, _ := windows.UTF16PtrFromString(filepath.Join(store, devkey.FileKey))
		h, err := windows.CreateFile(kp, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			lg.Printf("probe: 8 device key file, open for reading: refused (%v)", err)
		} else {
			windows.CloseHandle(h)
			lg.Printf("probe: 8 device key file, open for reading: ALLOWED (closed unread)")
		}
	}
	if failed {
		return enchost.ProbeStepFail
	}
	// 9 Media Foundation: hardware first, as the encoder host opens it
	cfg := media.EncoderConfig{W: 1280, H: 720, FPS: 30, BitrateBps: 2_000_000}
	e9, err := mfh264.New(cfg, mfh264.Options{Logf: func(f string, a ...any) { lg.Printf("probe: mf: "+f, a...) }})
	if err != nil {
		lg.Printf("probe: 9 Media Foundation H.264: FAILED: %v", err)
		return enchost.ProbeNoHW
	}
	st := e9.Stats()
	lg.Printf("probe: 9 Media Foundation H.264: %s (%s); hardware tried and given up: %q", e9.Name(), st.FriendlyName, st.HardwareTried)
	outN := 0
	for i := 0; i < 10; i++ {
		f := media.NewFrame(cfg.W, cfg.H)
		ef, err := e9.Encode(f)
		if err != nil {
			lg.Printf("probe: 10 encode picture %d: FAILED: %v", i, err)
			break
		}
		if ef != nil && len(ef.Data) > 0 {
			outN++
		}
	}
	isHW := e9.Name() == "mf-h264-hw"
	lg.Printf("probe: 10 encoded 10 black pictures: %d outputs, by %s", outN, e9.Name())
	if err := e9.Close(); err != nil {
		lg.Printf("probe: 11 close: %v", err)
	}
	if isHW && outN > 0 {
		return enchost.ProbeHardware
	}
	return enchost.ProbeNoHW
}
