// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"bytes"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// rowStep: rows are compared this many at a time.
const rowStep = 16

// changedRows appends to parts the bands of rows in which two pictures of w x h pixels, without gaps between
// their rows, differ.
func changedRows(parts []media.Rect, was, is []byte, w, h int) []media.Rect {
	open := false
	for y := 0; y < h; y += rowStep {
		to := min(h, y+rowStep)
		if bytes.Equal(was[y*w*4:to*w*4], is[y*w*4:to*w*4]) {
			open = false
		} else if open {
			parts[len(parts)-1].Y1 = to
		} else {
			parts, open = append(parts, media.Rect{X0: 0, Y0: y, X1: w, Y1: to}), true
		}
	}
	return parts
}
