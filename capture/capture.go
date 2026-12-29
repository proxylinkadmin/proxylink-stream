// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package capture hands out the picture of the Windows console's input
// desktop: Desktop Duplication (DXGI) where it exists, GDI BitBlt where it
// does not. VIEW ONLY: there is no input, clipboard, hook or SAS code here and
// a test fails if any appears.
//
// Everything Windows-specific is compiled only for Windows and has never run:
// this package was written and cross-compiled on Linux. What the compiler
// checked is listed here; what only a Windows run can show is not proven by
// the tests.
//
// References, behaviour only and from memory, no code copied: Microsoft's
// documentation of the Desktop Duplication API, WebRTC's desktop_capture and
// Chromium remoting (BSD) for following the input desktop, MeshAgent
// (Apache-2.0) for the GDI path.
package capture

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Stats is what the capturer counted, for the session's counters.
type Stats struct {
	Path           string // "dxgi" or "gdi": the path in use now
	Frames         uint64 // pictures handed out
	Timeouts       uint64 // waits that ended with nothing new
	Reinits        uint64 // times the path was torn down and built again (desktop switch, access lost, mode change)
	ReinitFailures uint64 // attempts to build it again that failed
	Fallbacks      uint64 // times "auto" left dxgi for gdi
	Returns        uint64 // times "auto" went back from gdi to dxgi
	BlackHeld      uint64 // black dxgi pictures that were not handed out (blackwatch.go)
	W, H           int
	Desktop        string // name of the desktop the capture thread is attached to ("Default", "Winlogon", ...)
	Adapter        string // dxgi: the adapter's own description
	InSystemMemory bool   // dxgi: the desktop image is in system memory (software adapter)
	Rotation       uint32 // dxgi: DXGI_MODE_ROTATION of the output; anything but 0 or 1 is NOT handled
	Parts          uint64 // dxgi: pictures of which Windows said what changed
	Wholes         uint64 // dxgi: pictures of which nothing is known (the first after a build, or Windows did not say)
	Rects          uint64 // dxgi: rectangles in the Parts, moved areas included
	Again          uint64 // dxgi: times the whole picture was fetched again from the graphics chip (again.go)
	LastError      string // the last failure, in words; "" when none happened
}

// seq names pictures (media.BGRA.Seq). One counter for all paths, so that two of them never share a name.
var seq atomic.Uint64

// Capturer is a media.Capturer that also counts.
type Capturer interface {
	media.Capturer
	Stats() Stats
}

// ErrUnsupported is returned by Open on anything but Windows.
var ErrUnsupported = errors.New("capture: only built for Windows")

// Open starts a capturer.
//
//	"" or "auto": dxgi; gdi when dxgi cannot be opened or stays broken for
//	              5 seconds, or gives only black where gdi has a picture; from
//	              gdi, dxgi is tried again every 10 seconds, less often when
//	              it keeps giving black
//	"dxgi":       Desktop Duplication only (an error where it does not exist)
//	"gdi":        BitBlt only
//
// The mouse pointer is NOT in the picture on the dxgi path (Desktop
// Duplication delivers it separately and this package does not draw it). On the gdi
// path BitBlt does not include it either.
func Open(prefer string) (Capturer, error) {
	switch prefer {
	case "", "auto":
		prefer = "auto"
	case "dxgi", "gdi":
	default:
		return nil, fmt.Errorf("capture: unknown path %q (auto, dxgi, gdi)", prefer)
	}
	return open(prefer)
}

// newest: the mark of the capturer opened last (one capture at a time; it holds a few words, no picture).
var newest atomic.Pointer[doing.Mark]

// Doing: the Windows call the newest capturer's thread is in, also while Open has not returned it yet
// (package doing). No lock, never waits.
func Doing() (string, time.Time) { return newest.Load().Get() }

// ErrEnding: Next after Ending.
var ErrEnding = errors.New("capture: the session is ending")

// Ender is a Capturer that can be told, from any goroutine and while a Next runs, that nobody needs a
// picture any more: a path that is broken is not opened again, and Next gives ErrEnding.
type Ender interface{ Ending() }

// Screens is a Capturer that can list the PC's screens and show another one.
// A capturer starts on the main screen, every time.
type Screens interface {
	Screen() View
	Want(id uint8, seq uint32)
}
