// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package clipdata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"unicode/utf16"
)

// The other way: what Windows has on its clipboard, for the technician. It was put there by any
// program of the PC, so nothing in it is believed: every length is checked against the bytes that are there, and a picture's
// size is judged before anything is unpacked.

// ErrPicture: not a picture this can read.
var ErrPicture = errors.New("clipdata: not a picture that can be read")

// Paths: the full paths of a CF_HDROP, at most most of them, and how many there are.
func Paths(b []byte, most int) (paths []string, all int, err error) {
	if len(b) < 20 {
		return nil, 0, ErrPaths
	}
	at := binary.LittleEndian.Uint32(b)
	if binary.LittleEndian.Uint32(b[16:]) == 0 || at < 20 || uint64(at) > uint64(len(b)) || at%2 != 0 {
		return nil, 0, ErrPaths // not in UTF-16: no program of today does that
	}
	var u []uint16
	for b = b[at:]; len(b) >= 2; b = b[2:] {
		c := binary.LittleEndian.Uint16(b)
		if c != 0 {
			u = append(u, c)
			continue
		}
		if len(u) == 0 {
			break // two zeros: the end
		}
		if all++; len(paths) < most {
			paths = append(paths, string(utf16.Decode(u)))
		}
		u = u[:0]
	}
	if len(u) != 0 || all == 0 {
		return nil, 0, ErrPaths // cut off in a path, or nothing in it
	}
	return paths, all, nil
}

// Text: units as UTF-8. Half a character becomes the replacement sign.
func Text(units []uint16) []byte { return []byte(string(utf16.Decode(units))) }

// CleanPNG makes a PNG anew from the pixels of p, so nothing else that was in the file goes on. The limits are DIB's.
func CleanPNG(p []byte, maxPixels, maxBytes int) ([]byte, error) {
	c, err := png.DecodeConfig(bytes.NewReader(p))
	if err != nil || c.Width <= 0 || c.Height <= 0 {
		return nil, ErrPicture
	}
	switch c.ColorModel {
	case color.RGBA64Model, color.NRGBA64Model, color.Gray16Model:
		maxPixels /= 2
	}
	if !fits(c.Width, c.Height, maxPixels) {
		return nil, ErrTooLarge
	}
	m, err := png.Decode(bytes.NewReader(p))
	if err != nil {
		return nil, ErrPicture
	}
	return encode(m, maxBytes)
}

func fits(w, h, max int) bool { return w > 0 && h > 0 && w <= max && h <= max/w }

func encode(m image.Image, maxBytes int) ([]byte, error) {
	for _, level := range []png.CompressionLevel{png.BestSpeed, png.DefaultCompression} {
		b := &bytes.Buffer{}
		e := png.Encoder{CompressionLevel: level}
		if err := e.Encode(b, m); err != nil {
			return nil, ErrPicture
		}
		if b.Len() <= maxBytes {
			return b.Bytes(), nil
		}
	}
	return nil, ErrTooLarge
}

// dib: the header of a CF_DIB or CF_DIBV5.
type dib struct {
	w, h   int
	up     bool // the bottom row first
	bits   int
	masks  [4]uint32 // red, green, blue, alpha; 0: none
	colors int       // entries of the table
	table  int       // where it begins
	pixels int
	stride int
}

const biRGB, biBitfields, biAlphaBitfields = 0, 3, 6

// DIBBytes: how many of the total bytes of a DIB are its header, its table and its pixels. head: its first bytes, 124 of them
// when there are so many. ErrTooLarge: more pixels than max, said before anything else is copied or unpacked.
func DIBBytes(head []byte, total, max int) (int, error) {
	d, err := dibHeader(head, max)
	if err != nil {
		return 0, err
	}
	n := d.pixels + d.stride*d.h
	if n > total {
		return 0, ErrPicture
	}
	return n, nil
}

func dibHeader(b []byte, max int) (d dib, err error) {
	if len(b) < 40 {
		return d, ErrPicture
	}
	size := int(binary.LittleEndian.Uint32(b))
	if size < 40 || size > 124 || size > len(b) {
		return d, ErrPicture
	}
	w, h := int32(binary.LittleEndian.Uint32(b[4:])), int32(binary.LittleEndian.Uint32(b[8:]))
	if d.up = h > 0; h < 0 && h != -1<<31 {
		h = -h
	}
	if w <= 0 || h <= 0 {
		return d, ErrPicture
	}
	d.w, d.h = int(w), int(h)
	if !fits(d.w, d.h, max) {
		return d, ErrTooLarge
	}
	d.bits = int(binary.LittleEndian.Uint16(b[14:]))
	how := binary.LittleEndian.Uint32(b[16:])
	used := binary.LittleEndian.Uint32(b[32:])
	d.table = size
	switch d.bits {
	case 1, 4, 8:
		if how != biRGB || used > 1<<d.bits {
			return d, ErrPicture // RLE: Windows gives the same picture without it
		}
		if d.colors = int(used); used == 0 {
			d.colors = 1 << d.bits
		}
	case 16, 24, 32:
		if used > 256 {
			return d, ErrPicture
		}
		d.colors = int(used) // a hint, but it takes its place
		switch {
		case how == biRGB && d.bits == 16:
			d.masks = [4]uint32{0x7C00, 0x3E0, 0x1F}
		case how == biRGB:
			d.masks = [4]uint32{0xFF0000, 0xFF00, 0xFF}
		case (how == biBitfields || how == biAlphaBitfields) && d.bits != 24:
			n := 3
			if how == biAlphaBitfields || size >= 56 {
				n = 4
			}
			if size == 40 { // the masks stand behind the header
				d.table += 4 * n
			}
			if len(b) < 40+4*n {
				return d, ErrPicture
			}
			for i := 0; i < n; i++ {
				d.masks[i] = binary.LittleEndian.Uint32(b[40+4*i:])
			}
		default:
			return d, ErrPicture
		}
	default:
		return d, ErrPicture
	}
	d.pixels = d.table + 4*d.colors
	d.stride = (d.w*d.bits + 31) / 32 * 4
	return d, nil
}

// field: the part of v that mask takes, as 8 bits.
func field(v, mask uint32) byte {
	if mask == 0 {
		return 0
	}
	v &= mask
	for mask&1 == 0 {
		mask, v = mask>>1, v>>1
	}
	return byte(uint64(v) * 255 / uint64(mask))
}

// PNG of a CF_DIB or CF_DIBV5. Transparency only where the header names a mask for it and some pixel uses it: many programs
// leave that byte 0 in a picture that is not transparent at all.
func PNG(b []byte, maxPixels, maxBytes int) ([]byte, error) {
	d, err := dibHeader(b, maxPixels)
	if err != nil {
		return nil, err
	}
	if len(b) < d.pixels || (len(b)-d.pixels)/d.stride < d.h {
		return nil, ErrPicture // it says it is larger than it is
	}
	m := image.NewNRGBA(image.Rect(0, 0, d.w, d.h))
	clear := true
	plain := d.masks == [4]uint32{0xFF0000, 0xFF00, 0xFF} || d.masks == [4]uint32{0xFF0000, 0xFF00, 0xFF, 0xFF000000}
	for y := 0; y < d.h; y++ {
		row := y
		if d.up {
			row = d.h - 1 - y
		}
		in, out := b[d.pixels+row*d.stride:][:d.stride], m.Pix[y*m.Stride:][:4*d.w]
		for x := 0; x < d.w; x++ {
			o := out[4*x : 4*x+4]
			o[3] = 255
			switch d.bits {
			case 1, 4, 8:
				i := int(in[x*d.bits/8]) >> (8 - d.bits - x*d.bits%8) & (1<<d.bits - 1)
				if i < d.colors {
					c := b[d.table+4*i:]
					o[0], o[1], o[2] = c[2], c[1], c[0]
				}
			case 24:
				o[0], o[1], o[2] = in[3*x+2], in[3*x+1], in[3*x]
			default:
				var v uint32
				if d.bits == 16 {
					v = uint32(binary.LittleEndian.Uint16(in[2*x:]))
				} else {
					v = binary.LittleEndian.Uint32(in[4*x:])
				}
				if d.bits == 32 && plain {
					o[0], o[1], o[2] = byte(v>>16), byte(v>>8), byte(v)
				} else {
					o[0], o[1], o[2] = field(v, d.masks[0]), field(v, d.masks[1]), field(v, d.masks[2])
				}
				if d.masks[3] != 0 {
					o[3] = field(v, d.masks[3])
					clear = clear && o[3] == 0
				}
			}
		}
	}
	if d.masks[3] != 0 && clear {
		for i := 3; i < len(m.Pix); i += 4 {
			m.Pix[i] = 255
		}
	}
	return encode(m, maxBytes)
}
