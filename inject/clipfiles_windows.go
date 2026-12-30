// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input && !support

package inject

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Files, one picture and a long text on the clipboard of a managed PC. Run ONLY by the files
// helper, as the signed-in user, like the short text of clip_windows.go. The support program has none of it.
//
// Beside the thing itself goes a mark of 16 random bytes in a format of our own, so that at the end of the session, by
// another helper, we empty the clipboard only while it still holds what we put there. And the three marks that keep all of
// it out of Windows' clipboard history and cloud copy, which we could not empty.

const (
	cfDIB          = 8
	cfHDrop        = 15
	dropEffectCopy = 1
	markFormat     = "ProxyLink.Paste"
)

var procRegisterFormat = user32.NewProc("RegisterClipboardFormatW")

// FileClip is xfer.Clip.
type FileClip struct{}

var _ xfer.Clip = FileClip{}

type clipBlock struct{ format, h uintptr }

func registered(name string) (uintptr, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	f, _, e := procRegisterFormat.Call(uintptr(unsafe.Pointer(p)))
	if f == 0 {
		return 0, fmt.Errorf("the clipboard format %s: %w", name, e)
	}
	return f, nil
}

func globalBytes(b []byte) (uintptr, error) {
	h, _, e := procGlobalAlloc.Call(gmemMoveable, uintptr(len(b)))
	if h == 0 {
		return 0, e
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return 0, e
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(globalPtr(p))), len(b)), b)
	procGlobalUnlock.Call(h)
	return h, nil
}

// putBlocks: every piece is made before the clipboard is emptied, so what can be refused leaves the user's own copy.
// After that the clipboard holds all of them or nothing.
func putBlocks(mark [16]byte, pieces ...func() (uintptr, []byte, error)) error {
	var blocks []clipBlock
	defer func() {
		for _, b := range blocks { // those Windows did not take
			procGlobalFree.Call(b.h)
		}
	}()
	marks := []func() (uintptr, []byte, error){named(markFormat, mark[:])}
	for _, name := range clipMarks {
		marks = append(marks, named(name, make([]byte, 4)))
	}
	pieces = append(marks, pieces...) // before the content: without all of them there is none
	for _, piece := range pieces {
		f, b, err := piece()
		if err != nil {
			return err
		}
		h, err := globalBytes(b)
		if err != nil {
			return err
		}
		blocks = append(blocks, clipBlock{f, h})
	}
	// The last look, after everything that takes time: a lock or a permission prompt may have come since the paste was asked for.
	if h, name, err := openInput(desktopReadObjects); err != nil {
		return clipdata.ErrDesktop // Windows does not let a user's program open the secure one
	} else if procCloseDesktop.Call(h); name != "Default" {
		return clipdata.ErrDesktop
	}
	if err := open(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	if r, _, e := procEmptyClipboard.Call(); r == 0 {
		return fmt.Errorf("empty the clipboard: %w", e)
	}
	for len(blocks) > 0 {
		if r, _, e := procSetClipboardData.Call(blocks[0].format, blocks[0].h); r == 0 {
			procEmptyClipboard.Call()
			return fmt.Errorf("set the clipboard: %w", e)
		}
		blocks = blocks[1:] // it is Windows' now
	}
	return nil
}

func fixed(format uintptr, b []byte) func() (uintptr, []byte, error) {
	return func() (uintptr, []byte, error) { return format, b, nil }
}

func named(name string, b []byte) func() (uintptr, []byte, error) {
	return func() (uintptr, []byte, error) { f, err := registered(name); return f, b, err }
}

// Files: as Explorer's Copy puts them; the effect says copy, so a paste never moves them away.
func (FileClip) Files(paths []string, mark [16]byte) error {
	b, err := clipdata.DropFiles(paths)
	if err != nil {
		return err
	}
	return putBlocks(mark, fixed(cfHDrop, b), named("Preferred DropEffect", binary.LittleEndian.AppendUint32(nil, dropEffectCopy)))
}

// Picture: the PNG as it came for the programs that know it, and a DIB for the rest.
func (FileClip) Picture(png []byte, mark [16]byte) error {
	dib, err := clipdata.DIB(png, xfer.MaxClipPixels)
	if err != nil {
		return err
	}
	return putBlocks(mark, named("PNG", png), fixed(cfDIB, dib))
}

func (FileClip) Text(text []byte, mark [16]byte) error {
	units, err := clipdata.Units(text, xfer.MaxClipText)
	if err != nil {
		return err
	}
	b := make([]byte, 0, 2*len(units)+2)
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return putBlocks(mark, fixed(cfUnicodeText, append(b, 0, 0)))
}

// ours: the clipboard, open now, holds what was put with mark.
func ours(mark [16]byte) bool {
	m, ok := markThere()
	return ok && subtle.ConstantTimeCompare(m[:], mark[:]) == 1
}

// markThere: our mark on the clipboard, which is open now. ok=false: there is none.
func markThere() (m [16]byte, ok bool) {
	f, err := registered(markFormat)
	if err != nil {
		return m, false
	}
	if r, _, _ := procIsClipboardFormatAvailable.Call(f); r == 0 {
		return m, false
	}
	h, _, _ := procGetClipboardData.Call(f)
	if h == 0 {
		return m, false
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return m, false
	}
	defer procGlobalUnlock.Call(h)
	if n, _, _ := procGlobalSize.Call(h); n < 16 {
		return m, false
	}
	copy(m[:], unsafe.Slice((*byte)(unsafe.Pointer(globalPtr(p))), 16))
	return m, true
}

func (FileClip) Ours(mark [16]byte) bool {
	if open() != nil {
		return false
	}
	defer procCloseClipboard.Call()
	return ours(mark)
}

// Empty: only what is still ours, looked at and emptied without letting go of the clipboard between.
func (FileClip) Empty(mark [16]byte) error {
	if err := open(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	if !ours(mark) {
		return nil
	}
	if r, _, e := procEmptyClipboard.Call(); r == 0 {
		return fmt.Errorf("empty the clipboard: %w", e)
	}
	return nil
}

// EmptyLost: xfer.Clip. A clipboard without our format is not even opened.
func (FileClip) EmptyLost(live [][16]byte) error {
	f, err := registered(markFormat)
	if err != nil {
		return err
	}
	if r, _, _ := procIsClipboardFormatAvailable.Call(f); r == 0 {
		return nil
	}
	if err := open(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	m, ok := markThere()
	if !ok || slices.Contains(live, m) {
		return nil
	}
	if r, _, e := procEmptyClipboard.Call(); r == 0 {
		return fmt.Errorf("empty the clipboard: %w", e)
	}
	return nil
}

// Clip is what the files helper of this build puts on the clipboard with.
func Clip() xfer.Clip { return FileClip{} }
