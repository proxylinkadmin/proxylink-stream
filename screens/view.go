// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package screens

// View is what the capture says about the PC's screens, read by the streamer
// after a call of Next.
//
// Epoch moves only in a call that handed out a picture, and that picture is
// the first one of the screen (or of the rectangle) the view names: the
// streamer may tie everything it does for a change of screen to that picture.
// Served moves when a wish (the capture's Want) was answered, with or without a new
// picture. The list, Monitors and ListSeq follow what Windows lists and may
// change in any call.
type View struct {
	OK       bool   // the screens could be listed
	Epoch    uint32 // the picture is of another screen, or its screen moved to another place, or a wish made the capture start again
	Served   uint32 // the sequence number of the last wish answered
	ListSeq  uint32 // moves when List or Monitors changed
	Shown    uint8  // the id of the screen in the picture (0: not known)
	Main     bool   // it is the main screen
	Lost     bool   // the last change of Epoch or Served ended on the main screen because the wished one was not there
	X, Y     int32  // the shown screen's rectangle, physical pixels
	W, H     int32
	Monitors int // how many monitors Windows counted when the list was made
	// VX, VY, VW, VH: the rectangle of all screens together (Windows' virtual
	// screen) as it stood then. Whoever maps a click with X, Y, W, H compares
	// these and Monitors with what Windows says at that moment.
	VX, VY, VW, VH int32
	List           []Output
}
