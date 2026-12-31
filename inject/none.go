// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !(windows && input)

package inject

import (
	"errors"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The view-only build (and every build off Windows): no input, no clipboard,
// no Ctrl+Alt+Del. Every function says so.

const Available = false

// SecureDesktops: none without input.
var SecureDesktops []string

// ErrTooLong: see clip_windows.go. Nothing here gives it.
var ErrTooLong = errors.New("the clipboard text is longer than the limit")

var ErrNotInThisBuild = errors.New("inject: not in this build (built without -tags input, or not for Windows)")

func Prepare() error                     { return ErrNotInThisBuild }
func New() (input.Injector, error)       { return nil, ErrNotInThisBuild }
func PolicyWord() string                 { return "not_in_this_build" }
func SASAllowed(string) bool             { return false }
func CtrlAltDel() error                  { return ErrNotInThisBuild }
func Lock() error                        { return ErrNotInThisBuild }
func ClipPut([]uint16) error             { return ErrNotInThisBuild }
func ClipPutMarked([]uint16) error       { return ErrNotInThisBuild }
func ClipGet() ([]uint16, uint32, error) { return nil, 0, ErrNotInThisBuild }
func Nudge() error                       { return ErrNotInThisBuild }
func ClipSequence() uint32               { return 0 }
