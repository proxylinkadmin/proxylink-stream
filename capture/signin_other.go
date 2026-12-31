// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package capture

// SessionSignIn: there are no Windows sessions here.
func SessionSignIn(uint32) (who SignIn, active bool, seat Seat) { return }

// SignInReady: ... and nothing to capture.
func SignInReady(uint32, SignIn) error { return ErrUnsupported }

// InputDesktop: ... and no desktops.
func InputDesktop() string { return "" }

// SignInGone: ... and nobody to sign out.
func SignInGone(uint32, SignIn) (gone, ok bool) { return }
