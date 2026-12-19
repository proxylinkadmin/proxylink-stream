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
	W, H           int
	Desktop        string // name of the desktop the capture thread is attached to ("Default", "Winlogon", ...)
	Adapter        string // dxgi: the adapter's own description
	InSystemMemory bool   // dxgi: the desktop image is in system memory (software adapter)
	Rotation       uint32 // dxgi: DXGI_MODE_ROTATION of the output; anything but 0 or 1 is NOT handled
	LastError      string // the last failure, in words; "" when none happened
}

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
//	              5 seconds; from gdi, dxgi is tried again every 10 seconds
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
