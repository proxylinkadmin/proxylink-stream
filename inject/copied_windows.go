// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input && !support

package inject

import (
	"errors"
	"runtime"
	"time"
	"unsafe"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// What the person at the PC, or a technician with their hands on it, copied there, for the technician.
// Run ONLY by a files helper of its own, as the signed-in user. The clipboard is opened first and its number read while it is
// open; only then is anything asked for. What is on it is copied out and the clipboard closed before anything is unpacked.

var procCountClipboardFormats = user32.NewProc("CountClipboardFormats")

var _ xfer.CopyReader = FileClip{}

func offers(format uintptr) bool {
	r, _, _ := procIsClipboardFormatAvailable.Call(format)
	return r != 0
}

func offersNamed(name string) (uintptr, bool) {
	f, err := registered(name)
	return f, err == nil && offers(f)
}

// raw: the bytes of one format of the clipboard, which is open now. want says how many of the size that is there it takes, from
// the first bytes.
func raw(format uintptr, want func(head []byte, size int) (int, error)) ([]byte, error) {
	h, _, e := procGetClipboardData.Call(format)
	if h == 0 {
		return nil, e
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		return nil, e
	}
	defer procGlobalUnlock.Call(h)
	size, _, _ := procGlobalSize.Call(h)
	b := unsafe.Slice((*byte)(unsafe.Pointer(globalPtr(p))), int(size))
	n, err := want(b[:min(len(b), 124)], len(b))
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), b[:n]...), nil
}

func upTo(most int) func([]byte, int) (int, error) {
	return func(_ []byte, size int) (int, error) {
		if size > most {
			return 0, clipdata.ErrTooLarge
		}
		return size, nil
	}
}

const (
	maxDrop = 32 << 20                // a list of files: some 100,000 paths
	maxPNG  = 2 * xfer.MaxClipPicture // it is made anew, and may get smaller
)

func (FileClip) Copied(w xfer.CopyWant) (xfer.Copied, error) {
	runtime.LockOSThread() // an open clipboard belongs to the thread
	defer runtime.UnlockOSThread()
	if h, name, err := openInput(desktopReadObjects); err != nil {
		return xfer.Copied{}, clipdata.ErrDesktop
	} else if procCloseDesktop.Call(h); name != "Default" {
		return xfer.Copied{}, clipdata.ErrDesktop
	}
	c, unpack, err := takeCopy(w)
	// A program may empty the clipboard first and put its copy there a moment later (PrintScreen: 130 ms,
	// measured). An empty one has nobody's content, so nothing is told by waiting for it.
	for i := 0; i < 10 && errors.Is(err, errEmpty) && w.Newer != nil && w.Newer(); i++ {
		time.Sleep(100 * time.Millisecond)
		c, unpack, err = takeCopy(w)
	}
	if errors.Is(err, errEmpty) {
		err = nil
	}
	if err != nil || unpack == nil {
		return c, err
	}
	c.Data, err = unpack()
	if c.Kind == xfer.CopyPicture && errors.Is(err, clipdata.ErrPicture) {
		// A PNG that is none: the same picture may lie beside it in the ordinary form, while nothing newer is there.
		is := c.Clip
		again, unpack, e := takePicture(is)
		if e == nil && unpack != nil {
			again.Data, err = unpack()
			return again, err
		}
	}
	return c, err
}

// takePicture: the ordinary picture only, of the very copy that has the number is.
func takePicture(is uint32) (c xfer.Copied, unpack func() ([]byte, error), err error) {
	if err := open(); err != nil {
		return c, nil, err
	}
	defer procCloseClipboard.Call()
	c = xfer.Copied{Clip: ClipSequence(), Kind: xfer.CopyPicture}
	if is == 0 || c.Clip != is || !offers(cfDIB) {
		return c, nil, nil
	}
	unpack, err = ordinary()
	return c, unpack, err
}

// ordinary: CF_DIB of the clipboard, which is open now.
func ordinary() (func() ([]byte, error), error) {
	b, err := raw(cfDIB, func(head []byte, size int) (int, error) { return clipdata.DIBBytes(head, size, xfer.MaxClipPixels) })
	if err != nil {
		return nil, err
	}
	return func() ([]byte, error) { return clipdata.PNG(b, xfer.MaxClipPixels, xfer.MaxClipPicture) }, nil
}

var errEmpty = errors.New("inject: there is nothing on the clipboard")

// takeCopy holds the clipboard open. unpack: what is left to do with what was taken, without it.
func takeCopy(w xfer.CopyWant) (c xfer.Copied, unpack func() ([]byte, error), err error) {
	if err := open(); err != nil {
		return c, nil, err
	}
	defer procCloseClipboard.Call()
	c = xfer.Copied{Clip: ClipSequence(), Kind: xfer.CopyNone}
	if !w.Takes(c.Clip) {
		return c, nil, nil
	}
	if n, _, _ := procCountClipboardFormats.Call(); n == 0 {
		return c, nil, errEmpty
	}
	if _, ok := markThere(); ok {
		if !w.Guest {
			c.Kind = xfer.CopyOurs
		}
		return c, nil, nil
	}
	if offers(cfUnicodeText) {
		units, err := clipUnits(xfer.MaxClipText)
		if errors.Is(err, ErrTooLong) {
			err = clipdata.ErrTooLarge
		}
		if err != nil {
			return c, nil, err
		}
		if len(units) > 0 {
			c.Kind = xfer.CopyText
			return c, func() ([]byte, error) { return clipdata.Text(units), nil }, nil
		}
	}
	if offers(cfHDrop) {
		b, err := raw(cfHDrop, upTo(maxDrop))
		if err != nil {
			return c, nil, err
		}
		c.Kind = xfer.CopyFiles
		c.Paths, c.All, err = clipdata.Paths(b, xfer.MaxEntries)
		return c, nil, err
	}
	if f, ok := offersNamed("PNG"); ok {
		if b, err := raw(f, upTo(maxPNG)); err == nil {
			c.Kind = xfer.CopyPicture
			return c, func() ([]byte, error) { return clipdata.CleanPNG(b, xfer.MaxClipPixels, xfer.MaxClipPicture) }, nil
		} else if errors.Is(err, clipdata.ErrTooLarge) {
			return c, nil, err
		}
	}
	// Never CF_DIBV5: where Windows makes it out of another kind, three masks stand behind its header that the header does not
	// tell of, and the picture is moved by them (seen on Windows 11). Whoever has the one has CF_DIB too.
	if offers(cfDIB) {
		unpack, err := ordinary()
		if err == nil {
			c.Kind = xfer.CopyPicture
		}
		return c, unpack, err
	}
	for _, n := range []string{"FileGroupDescriptorW", "FileGroupDescriptor"} {
		if _, ok := offersNamed(n); ok {
			c.Kind = xfer.CopyProgram
		}
	}
	return c, nil, nil
}
