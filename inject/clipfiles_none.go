// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !(windows && input && !support)

package inject

import "github.com/proxylinkadmin/proxylink-stream/xfer"

// Clip: no files, no picture and no long text on the clipboard in the view-only build and in the support program.
func Clip() xfer.Clip { return nil }
