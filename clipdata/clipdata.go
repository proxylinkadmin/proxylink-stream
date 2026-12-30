// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package clipdata makes the bytes Windows wants on its clipboard for files, a picture and a long text out of what a
// technician pasted. It calls nothing of Windows: package inject puts them there, in the files
// helper, as the signed-in user.
package clipdata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrNotPNG   = errors.New("clipdata: not a PNG picture")
	ErrTooLarge = errors.New("clipdata: larger than the limit")
	ErrText     = errors.New("clipdata: not a text for the clipboard")
	ErrPaths    = errors.New("clipdata: not a list of full paths")
	// ErrDesktop: the screen is not the user's desktop now (lock, sign-in, a permission prompt).
	ErrDesktop = errors.New("clipdata: not the user's desktop")
)

// DropFiles: CF_HDROP, a DROPFILES header and the full paths, each with its 0 and one more at the end.
// https://learn.microsoft.com/windows/win32/api/shlobj_core/ns-shlobj_core-dropfiles
func DropFiles(paths []string) ([]byte, error) {
	if len(paths) == 0 {
		return nil, ErrPaths
	}
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b, 20)     // pFiles: where the list begins
	binary.LittleEndian.PutUint32(b[16:], 1) // fWide
	for _, p := range paths {
		if len(p) < 4 || p[1] != ':' || p[2] != '\\' {
			return nil, ErrPaths // a full path on a drive of this PC, never a share
		}
		for _, u := range utf16.Encode([]rune(p)) {
			if u == 0 {
				return nil, ErrPaths
			}
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		b = append(b, 0, 0)
	}
	return append(b, 0, 0), nil
}

// DIB: CF_DIB of a PNG, 24 bits, what is transparent over white (a DIB has no agreed way to say transparent, and
// programs that know better take the PNG beside it). The size in pixels is read and judged before anything is unpacked;
// a picture of 16 bits a colour needs twice the memory, so it may have half the pixels. So does one in 16 bits of grey: with a
// transparent grey (tRNS) it unpacks to the same 8 bytes a pixel, and its header does not say which it is.
func DIB(p []byte, maxPixels int) ([]byte, error) {
	c, err := png.DecodeConfig(bytes.NewReader(p))
	if err != nil || c.Width <= 0 || c.Height <= 0 {
		return nil, ErrNotPNG
	}
	switch c.ColorModel {
	case color.RGBA64Model, color.NRGBA64Model, color.Gray16Model:
		maxPixels /= 2
	}
	if c.Width > maxPixels || c.Height > maxPixels/c.Width {
		return nil, ErrTooLarge
	}
	m, err := png.Decode(bytes.NewReader(p))
	if err != nil {
		return nil, ErrNotPNG
	}
	w, h := c.Width, c.Height
	stride := (3*w + 3) &^ 3
	b := make([]byte, 40+stride*h)
	binary.LittleEndian.PutUint32(b, 40) // BITMAPINFOHEADER
	binary.LittleEndian.PutUint32(b[4:], uint32(w))
	binary.LittleEndian.PutUint32(b[8:], uint32(h)) // positive: the bottom row first
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint16(b[14:], 24)
	binary.LittleEndian.PutUint32(b[20:], uint32(stride*h))
	for y := 0; y < h; y++ {
		fillRow(b[40+stride*(h-1-y):][:3*w], m, y)
	}
	return b, nil
}

func fillRow(out []byte, m image.Image, y int) {
	r := m.Bounds()
	switch m := m.(type) {
	case *image.NRGBA:
		in := m.Pix[y*m.Stride:]
		for o, i := 0, 0; o < len(out); o, i = o+3, i+4 {
			a := uint32(in[i+3])
			for k := 0; k < 3; k++ {
				out[o+k] = byte((uint32(in[i+2-k])*a + 255*(255-a) + 127) / 255)
			}
		}
	case *image.RGBA:
		in := m.Pix[y*m.Stride:]
		for o, i := 0, 0; o < len(out); o, i = o+3, i+4 {
			under := 255 - in[i+3]
			out[o], out[o+1], out[o+2] = in[i+2]+under, in[i+1]+under, in[i]+under
		}
	default:
		for o, x := 0, r.Min.X; o < len(out); o, x = o+3, x+1 {
			cr, cg, cb, ca := m.At(x, r.Min.Y+y).RGBA()
			under := 0xFFFF - ca
			out[o], out[o+1], out[o+2] = byte((cb+under)>>8), byte((cg+under)>>8), byte((cr+under)>>8)
		}
	}
}

// Units: a UTF-8 text as Windows' units, with the rule of a short text (input.KindClipPut): no control character but tab
// and line ends, at least one unit and at most max.
func Units(text []byte, max int) ([]uint16, error) {
	if !utf8.Valid(text) {
		return nil, ErrText
	}
	for _, c := range text {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return nil, ErrText
		}
	}
	if len(text) > 3*max {
		return nil, ErrTooLarge
	}
	u := utf16.Encode([]rune(string(text)))
	switch {
	case len(u) == 0:
		return nil, ErrText
	case len(u) > max:
		return nil, ErrTooLarge
	}
	return u, nil
}
