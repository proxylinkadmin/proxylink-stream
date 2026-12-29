// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

// Rect in desktop pixels (physical: the worker is per-monitor DPI aware or it
// refuses input).
type Rect struct{ Left, Top, W, H int32 }

// Absolute maps a picture pixel to Windows' absolute pointer units (ABSOLUTE |
// VIRTUALDESK, 0..65535 across the virtual screen). out is
// the captured output (the picture is its top-left w x h), virt the virtual
// screen. ok is false for a pixel outside the picture or a geometry that
// cannot be right: such a click is dropped, never moved to an edge.
func Absolute(x, y uint16, picW, picH int, out, virt Rect) (nx, ny int32, ok bool) {
	if int(x) >= picW || int(y) >= picH || picW <= 0 || picH <= 0 || virt.W < 2 || virt.H < 2 {
		return 0, 0, false
	}
	if picW > int(out.W) || picH > int(out.H) {
		return 0, 0, false
	}
	px := int64(out.Left) + int64(x)
	py := int64(out.Top) + int64(y)
	if px < int64(virt.Left) || py < int64(virt.Top) || px >= int64(virt.Left)+int64(virt.W) || py >= int64(virt.Top)+int64(virt.H) {
		return 0, 0, false
	}
	nx = int32(((px-int64(virt.Left))*65535 + int64(virt.W-1)/2) / int64(virt.W-1))
	ny = int32(((py-int64(virt.Top))*65535 + int64(virt.H-1)/2) / int64(virt.H-1))
	return nx, ny, true
}

// FromScaled: the screen's pixel for a pixel of a picture that is n pixels long and shows full pixels
// (a picture made smaller, media.Scaler). The first and the last pixel of the picture are the screen's
// own first and last, so its edges can be reached. x is inside the picture; Absolute refuses the rest.
func FromScaled(x uint16, n, full int) uint16 {
	if full <= n || n < 2 || int(x) >= n {
		return x
	}
	return uint16((int64(x)*int64(full-1) + int64(n-1)/2) / int64(n-1))
}

// Back: the inverse of Absolute, as Windows maps normalised units to a pixel
// (tests: every pixel must land on itself).
func Back(nx, ny int32, virt Rect) (px, py int32) {
	px = virt.Left + int32((int64(nx)*int64(virt.W-1)+32767)/65535)
	py = virt.Top + int32((int64(ny)*int64(virt.H-1)+32767)/65535)
	return
}
