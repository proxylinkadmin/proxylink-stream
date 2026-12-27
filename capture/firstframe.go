// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

// keepFrame: whether a frame Desktop Duplication handed out is a new picture.
//
// A frame whose LastPresentTime is 0 carries only a pointer update, and the
// picture already sent stands; EXCEPT the first frame after the duplication
// was built (fresh). A new duplication's first frame holds the whole desktop
// image, and after a desktop switch (the sign-in box, the Ctrl+Alt+Del menu,
// a UAC prompt on the secure desktop) nothing may present on that still
// screen for a long time: skipping it would leave the picture of the OLD
// desktop on the viewer's screen, which reads as a frozen picture.
// That first frame can also be empty, all black: blackwatch.go looks at it.
func keepFrame(fresh bool, lastPresentTime int64) bool {
	return fresh || lastPresentTime != 0
}
