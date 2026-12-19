// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package inject is the ONE package that names Windows input, clipboard and
// Ctrl+Alt+Del calls. Its Windows files are built
// only with the build tag "input":
//
//	GOOS=windows go build -tags input ./cmd/streamer   -> the input build
//	GOOS=windows go build ./cmd/streamer               -> the view-only build:
//	                                                       none of these calls
//
// Three parts, each run by a different process:
//
//   - the injector (inject_windows.go): the WORKER (SYSTEM, the console
//     session) calls SendInput on a thread attached to the input desktop;
//   - Ctrl+Alt+Del (sas_windows.go): the SERVICE (session 0) reads the PC's
//     SoftwareSASGeneration policy and calls SendSAS. It never writes the
//     policy;
//   - the clipboard (clip_windows.go): a HELPER process the service starts
//     with the signed-in user's own token, never SYSTEM.
//
// Behaviour as Microsoft documents SendInput, OpenInputDesktop,
// SetThreadDesktop, GetKeyboardLayout, SendSAS and the clipboard functions;
// nothing copied. Nothing here has run on Windows: it was cross-compiled on
// Linux.
package inject
