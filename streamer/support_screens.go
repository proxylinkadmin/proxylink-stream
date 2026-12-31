// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import "github.com/proxylinkadmin/proxylink-stream/screens"

// pinned: src for the pinned session only. It can what src can: name its desktop, list its screens.
func pinned(src FrameSource, here func() bool) FrameSource {
	p := pinnedSource{src: src, here: here}
	n, named := src.(desktopNamer)
	ss, many := src.(ScreenSource)
	switch {
	case named && many:
		return struct {
			pinnedNamedSource
			pinnedScreens
		}{pinnedNamedSource{p, n}, pinnedScreens{ss, here}}
	case many:
		return struct {
			pinnedSource
			pinnedScreens
		}{p, pinnedScreens{ss, here}}
	case named:
		return pinnedNamedSource{p, n}
	}
	return p
}

// pinnedScreens: the PC's screens, for the pinned session only.
type pinnedScreens struct {
	of    ScreenSource
	front func() bool
}

func (p pinnedScreens) Screen() screens.View { return p.of.Screen() }

// Want: no other screen is asked for while this session is not in front of its person. The wish is not kept: the
// next Next ends the session (ErrConsoleMoved).
func (p pinnedScreens) Want(id uint8, seq uint32) {
	if p.front() {
		p.of.Want(id, seq)
	}
}
