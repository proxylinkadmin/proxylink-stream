// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"strconv"
	"strings"
)

// What a technician pastes on the picture and is more than a short text comes as ordinary
// uploads to a folder word of its own:
//
//	known:clipboard\7           the files of paste 7
//	known:clipboard\7\picture   its picture, named picture.png
//	known:clipboard\7\text      its long text, named text.txt, UTF-8
//
// The number is the page's, new for each paste. What it is stands in the signed bytes, so the server's log knows without
// asking and nobody between can change it. Only the PC knows which folder that is (cliphelp.go).
//
// ⛔ It is no folder for anything but an upload. CheckFolder refuses it, so a list, a download, a rename, a delete, a new
// folder, a folder copy and the clean list refuse it without a rule of their own; only Transfer.Check lets it in.
const (
	KnownClipboard = "known:clipboard"

	ClipFiles   byte = 1
	ClipPicture byte = 2
	ClipText    byte = 3

	ClipPictureName = "picture.png"
	ClipTextName    = "text.txt"

	// MaxPaste: the highest number of a paste.
	MaxPaste = 999_999_999
	// MaxClipPicture and MaxClipPixels: a picture's PNG, and what it unpacks to (three 4K screens are 25 million).
	MaxClipPicture = 32 << 20
	MaxClipPixels  = 40_000_000
	// MaxClipText: a text, in UTF-16 units as Windows and a browser count it; at most three bytes each in UTF-8.
	MaxClipText      = 1_000_000
	MaxClipTextBytes = 3 * MaxClipText
)

// ClipFolder: what the word f names. ok=false: it is not one.
func ClipFolder(f string) (what byte, paste uint32, ok bool) {
	rest, is := strings.CutPrefix(f, KnownClipboard+`\`)
	if !is {
		return 0, 0, false
	}
	num, kind, more := strings.Cut(rest, `\`)
	switch {
	case !more:
		what = ClipFiles
	case kind == "picture":
		what = ClipPicture
	case kind == "text":
		what = ClipText
	default:
		return 0, 0, false
	}
	if num == "" || len(num) > 9 || num[0] == '0' {
		return 0, 0, false // one way to write a number
	}
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return 0, 0, false
		}
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil || n > MaxPaste {
		return 0, 0, false
	}
	return what, uint32(n), true
}

// Why an upload to the word is refused beside the rules of names.
const (
	RefClipName = "clipboard_item_has_one_name"
	RefClipSize = "clipboard_item_size"
)

// CheckClipUpload: "" when name, of size bytes, may be uploaded to the word folder. The files' names have the rules of
// every upload.
func CheckClipUpload(folder, name string, size uint64) string {
	what, _, ok := ClipFolder(folder)
	most := uint64(0)
	switch {
	case !ok:
		return RefFolder
	case what == ClipFiles:
		return CheckUploadName(name)
	case what == ClipPicture && name == ClipPictureName:
		most = MaxClipPicture
	case what == ClipText && name == ClipTextName:
		most = MaxClipTextBytes
	default:
		return RefClipName
	}
	if size == 0 || size > most {
		return RefClipSize
	}
	return ""
}
