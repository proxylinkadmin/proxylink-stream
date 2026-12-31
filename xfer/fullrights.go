// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import "strings"

// Full rights (Remote Support: administrators' and other people's
// folders). Where the person signed in is an administrator the
// support program's files process has that person's FULL rights and not the plain ones, and a
// rename or a delete that the plain rights were denied is done with the full ones
// (winsvc/fulltoken_windows.go, Service.act). A managed PC's never are.
//
// Then a program WITHOUT rights on that PC could make us its hand: it puts a link in a folder
// it may write, or moves the known folder "Desktop" by a setting of the person's own, and the
// technician who sends a file there writes to C:\Windows for it. So a CHANGE goes to the folder
// that was named, or to one the person's plain rights could change as well:
//
//   - the folder's path from its handle is the path that was typed: go on. The technician
//     named this very folder;
//   - otherwise (a link in between, an 8.3 name, a known folder's word) the plain rights must
//     allow the same change, asked of the opened folder and not of a path: folder_is_a_link;
//   - a delete to the bin, which goes by a path, only where the plain rights could not change the path (steered).
//
// Looking and downloading follow links as before: they change nothing on that PC.
type rightsFS interface {
	// Full: this process has more rights than the person's programs have by themselves.
	Full() bool
	// PlainMay: the person's plain rights allow adding a file and a folder in d, and with item != ""
	// also taking that item away. No answer is a no.
	PlainMay(d Dir, item string) bool
	// OwnNew: whose the files and folders made from now on are: the person's, else the administrators'.
	// An owner may always change who may write to a file. So what lies where the plain rights could not
	// have put it is never the person's: any plain program of theirs could rewrite it afterwards.
	OwnNew(person bool) error
	// PlainSteers: could the person's plain rights put something else at the end of this path: take the item away, or a
	// folder on the way to it? No answer is a yes.
	PlainSteers(p string) bool
}

// steered: a delete to the bin goes by a path, because the shell takes nothing else. Our looks before it make the time
// for a swap short, they are no lock (recycle_windows.go), and a program of that person's can have the full rights
// called at will, with a "deny" on an item of its own. So they delete only where the plain ones cannot change what the path
// leads to. A rename goes by the handle and needs none of this.
func (h *helperState) steered(p string) Result {
	if fs, ok := h.fs.(rightsFS); supportRules && ok && fs.Full() && fs.PlainSteers(p) {
		return Denied
	}
	return OK
}

// maySteer: see above. d is folder, opened. item: what is there and goes away or gets another name (a rename, a
// delete, a file that is replaced), or "". makes: a file or a folder is made next, and gets its owner here.
func (h *helperState) maySteer(d Dir, folder, item string, makes bool) Result {
	fs, ok := h.fs.(rightsFS)
	if !supportRules || !ok || !fs.Full() {
		return OK
	}
	final, err := d.FinalPath()
	if err != nil {
		return HelperFailed
	}
	named := !UnderKnown(folder) && strings.EqualFold(strings.TrimRight(final, `\`), strings.TrimRight(folder, `\`))
	plain := fs.PlainMay(d, item)
	if !named && !plain {
		return FolderIsALink
	}
	if makes && fs.OwnNew(plain) != nil {
		return HelperFailed
	}
	return OK
}
