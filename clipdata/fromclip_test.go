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
	"math/rand"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestPathsOfTheClipboard(t *testing.T) {
	in := []string{`C:\a\Τιμολόγιο 😀.pdf`, `\\server\share\b.txt`, `C:\` + strings.Repeat("x", 400) + `\c`}
	raw := func(wide uint32, at uint32, paths ...string) []byte {
		b := binary.LittleEndian.AppendUint32(nil, at)
		b = binary.LittleEndian.AppendUint32(append(b, make([]byte, 12)...), wide)
		for _, p := range paths {
			for _, u := range append(utf16.Encode([]rune(p)), 0) {
				b = binary.LittleEndian.AppendUint16(b, u)
			}
		}
		return append(b, 0, 0)
	}
	good := raw(1, 20, in...)
	if got, all, err := Paths(append(good, 1, 2, 3), 10); err != nil || all != 3 || !slices.Equal(got, in) {
		t.Fatalf("%q %d %v", got, all, err)
	}
	if got, all, err := Paths(good, 2); err != nil || all != 3 || !slices.Equal(got, in[:2]) {
		t.Fatalf("at most two: %q %d %v", got, all, err)
	}
	many := make([]string, 5000)
	for i := range many {
		many[i] = `C:\a\` + strings.Repeat("n", i%7+1)
	}
	if got, all, err := Paths(raw(1, 20, many...), 2000); err != nil || all != 5000 || len(got) != 2000 {
		t.Fatalf("5,000: %d of %d, %v", len(got), all, err)
	}
	for what, b := range map[string][]byte{"nothing": nil, "only a header": good[:20], "not wide": raw(0, 20, in...), "none in it": raw(1, 20),
		"begins behind its end": raw(1, 9999, in...), "begins in the header": raw(1, 4, in...), "begins at an odd place": raw(1, 21, in...), "cut off in a path": good[:40]} {
		if _, _, err := Paths(b, 10); !errors.Is(err, ErrPaths) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestTextOfTheClipboard(t *testing.T) {
	if got := Text([]uint16{'a', 0x3BA, 0xD83D, 0xDE00, 0xD83D, 'b'}); string(got) != "aκ😀\uFFFDb" {
		t.Fatalf("%q", got)
	}
}

// header of a DIB. v5: a CF_DIBV5's, with an alpha mask.
func header(w, h int32, bits uint16, how uint32, used uint32, v5 bool) []byte {
	size := uint32(40)
	if v5 {
		size = 124
	}
	b := binary.LittleEndian.AppendUint32(nil, size)
	b = binary.LittleEndian.AppendUint32(b, uint32(w))
	b = binary.LittleEndian.AppendUint32(b, uint32(h))
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint16(b, bits)
	b = binary.LittleEndian.AppendUint32(b, how)
	b = append(b, make([]byte, 12)...)
	b = binary.LittleEndian.AppendUint32(b, used)
	b = append(b, 0, 0, 0, 0)
	if v5 {
		for _, m := range []uint32{0xFF0000, 0xFF00, 0xFF, 0xFF000000} {
			b = binary.LittleEndian.AppendUint32(b, m)
		}
		b = append(b, make([]byte, 124-56)...)
	}
	return b
}

func pixels(t *testing.T, b []byte, want ...color.NRGBA) {
	t.Helper()
	p, err := PNG(b, 1000, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	m, err := png.Decode(bytes.NewReader(p))
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range want {
		x, y := i%m.Bounds().Dx(), i/m.Bounds().Dx()
		if got := color.NRGBAModel.Convert(m.At(x, y)); got != c {
			t.Errorf("pixel %d,%d: %v, want %v", x, y, got, c)
		}
	}
}

func TestAPictureOfTheClipboard(t *testing.T) {
	red, green, blue, white := color.NRGBA{255, 0, 0, 255}, color.NRGBA{0, 255, 0, 255}, color.NRGBA{0, 0, 255, 255}, color.NRGBA{255, 255, 255, 255}
	join := func(b ...[]byte) []byte { return slices.Concat(b...) }
	t.Run("24 bits, the bottom row first", func(t *testing.T) {
		pixels(t, join(header(2, 2, 24, biRGB, 0, false), []byte{255, 0, 0, 255, 255, 255, 0, 0}, []byte{0, 0, 255, 0, 255, 0, 0, 0}), red, green, blue, white)
	})
	t.Run("32 bits, the top row first, a byte nobody set", func(t *testing.T) {
		pixels(t, join(header(2, -1, 32, biRGB, 0, false), []byte{0, 0, 255, 0, 0, 255, 0, 0}), red, green)
	})
	t.Run("V5, transparent", func(t *testing.T) {
		pixels(t, join(header(2, 1, 32, biBitfields, 0, true), []byte{0, 0, 255, 128, 255, 0, 0, 255}), color.NRGBA{255, 0, 0, 128}, blue)
	})
	t.Run("V5, where the program forgot the transparency", func(t *testing.T) {
		pixels(t, join(header(2, 1, 32, biBitfields, 0, true), []byte{0, 0, 255, 0, 255, 0, 0, 0}), red, blue)
	})
	t.Run("masks behind the old header", func(t *testing.T) {
		masks := []byte{0, 0xF8, 0, 0, 0xE0, 7, 0, 0, 0x1F, 0, 0, 0}
		pixels(t, join(header(2, 1, 16, biBitfields, 0, false), masks, []byte{0, 0xF8, 0x1F, 0}), red, blue)
	})
	t.Run("16 bits", func(t *testing.T) {
		pixels(t, join(header(2, 1, 16, biRGB, 0, false), []byte{0, 0x7C, 0xE0, 3}), red, green)
	})
	t.Run("a table of two colours", func(t *testing.T) {
		pixels(t, join(header(3, 1, 1, biRGB, 0, false), []byte{0, 0, 255, 0, 255, 0, 0, 0}, []byte{0b01000000, 0, 0, 0}), red, blue, red)
	})
	t.Run("a table that is shorter than the pixels say", func(t *testing.T) {
		pixels(t, join(header(2, 1, 8, biRGB, 1, false), []byte{0, 0, 255, 0}, []byte{0, 200, 0, 0}), red, color.NRGBA{0, 0, 0, 255})
	})
}

func TestAPictureThatLiesIsRefused(t *testing.T) {
	px := make([]byte, 64)
	for what, c := range map[string]struct {
		b    []byte
		want error
	}{
		"says it is larger than it is": {append(header(30, 30, 24, biRGB, 0, false), px...), ErrPicture},
		"cut in its header":            {header(1, 1, 24, biRGB, 0, false)[:30], ErrPicture},
		"a V5 cut in its header":       {header(1, 1, 32, biBitfields, 0, true)[:80], ErrPicture},
		"no width":                     {append(header(0, 1, 24, biRGB, 0, false), px...), ErrPicture},
		"a width below zero":           {append(header(-1, 1, 24, biRGB, 0, false), px...), ErrPicture},
		"the lowest height there is":   {append(header(1, -1<<31, 24, biRGB, 0, false), px...), ErrPicture},
		"too many pixels":              {append(header(1<<30, 1<<30, 32, biRGB, 0, false), px...), ErrTooLarge},
		"a pixel over":                 {append(header(1001, 1, 1, biRGB, 0, false), px...), ErrTooLarge},
		"packed":                       {append(header(1, 1, 8, 1, 0, false), px...), ErrPicture},
		"3 bits":                       {append(header(1, 1, 3, biRGB, 0, false), px...), ErrPicture},
		"a table of 2^31":              {append(header(1, 1, 8, biRGB, 1<<31, false), px...), ErrPicture},
		"a hint of 2^31 colours":       {append(header(1, 1, 24, biRGB, 1<<31, false), px...), ErrPicture},
	} {
		if _, err := PNG(c.b, 1000, 1<<20); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
	}
	if n, err := DIBBytes(header(10, 10, 24, biRGB, 0, false), 9999, 1000); err != nil || n != 40+32*10 {
		t.Errorf("how much of it is taken: %d, %v", n, err)
	}
	if _, err := DIBBytes(header(10, 10, 24, biRGB, 0, false), 40+32*10-1, 1000); !errors.Is(err, ErrPicture) {
		t.Errorf("a byte short: %v", err)
	}
}

// Whatever stands there, it ends in a word.
func TestDamagedClipboardsEndNothing(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	heads := [][]byte{header(5, 4, 1, biRGB, 0, false), header(5, 4, 8, biRGB, 0, false), header(5, -4, 16, biBitfields, 0, false), header(5, 4, 24, biRGB, 0, false), header(5, 4, 32, biBitfields, 0, true)}
	for i := 0; i < 5000; i++ {
		b := append(slices.Clone(heads[i%len(heads)]), make([]byte, rnd.Intn(1200))...)
		for j := 0; j < 4; j++ {
			b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
		}
		b = b[:rnd.Intn(len(b)+1)]
		if n, err := DIBBytes(b[:min(len(b), 124)], len(b), 1000); err == nil {
			if _, err := PNG(b[:n], 1000, 1<<20); err != nil {
				t.Fatalf("what DIBBytes takes PNG refuses: %v, %x", err, b[:min(len(b), 124)])
			}
		}
		Paths(b, 10)
		CleanPNG(b, 1000, 1<<20)
	}
}

func TestAPNGIsMadeAnew(t *testing.T) {
	m := image.NewNRGBA(image.Rect(0, 0, 10, 10))
	m.Set(3, 3, color.NRGBA{1, 2, 3, 200})
	p := enc(t, m)
	at := bytes.Index(p, []byte("IDAT")) - 4
	said := append(append(slices.Clone(p[:at]), "\x00\x00\x00\x06tEXtsecret\xFF\xFF\xFF\xFF"...), p[at:]...)
	if _, err := CleanPNG(said, 100, 1<<20); !errors.Is(err, ErrPicture) {
		t.Error("a damaged piece:", err)
	}
	got, err := CleanPNG(append(slices.Clone(p), "trailer: secret"...), 100, 1<<20)
	if err != nil || bytes.Contains(got, []byte("secret")) {
		t.Fatal("what stood behind the picture goes on", err)
	}
	if back, err := png.Decode(bytes.NewReader(got)); err != nil || color.NRGBAModel.Convert(back.At(3, 3)) != (color.NRGBA{1, 2, 3, 200}) {
		t.Fatal("not the same picture", err)
	}
	if _, err := CleanPNG(p, 99, 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Error("a pixel over:", err)
	}
	if _, err := CleanPNG(enc(t, image.NewNRGBA64(image.Rect(0, 0, 10, 10))), 199, 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Error("16 bits a colour have half the pixels:", err)
	}
	if _, err := CleanPNG(p, 100, 50); !errors.Is(err, ErrTooLarge) {
		t.Error("over the bytes:", err)
	}
}
