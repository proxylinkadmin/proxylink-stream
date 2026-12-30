// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package clipdata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
	"unicode/utf16"
)

func enc(t *testing.T, m image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, m); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDropFiles(t *testing.T) {
	in := []string{`C:\Users\anna\AppData\Local\ProxyLink\Clipboard\00\7\Τιμολόγιο.pdf`, `C:\a\b 😀.txt`}
	b, err := DropFiles(in)
	if err != nil || binary.LittleEndian.Uint32(b) != 20 || binary.LittleEndian.Uint32(b[16:]) != 1 || !bytes.Equal(b[4:16], make([]byte, 12)) {
		t.Fatal(err, b[:20])
	}
	var u []uint16
	for i := 20; i < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	if got := string(utf16.Decode(u)); got != strings.Join(in, "\x00")+"\x00\x00" {
		t.Fatalf("%q", got)
	}
	for _, bad := range [][]string{nil, {""}, {`\\host\share\a`}, {`a.txt`}, {"C:\\a\x00b"}, {`C:\ok.txt`, `\\?\C:\x`}} {
		if _, err := DropFiles(bad); !errors.Is(err, ErrPaths) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// A grey picture of 16 bits with a transparent grey unpacks to 8 bytes a pixel, and says only "grey": it has the limit of the
// other pictures of 16 bits.
func TestAGreyPictureOf16BitsHasHalfThePixels(t *testing.T) {
	p := enc(t, image.NewGray16(image.Rect(0, 0, 10, 10)))
	at := bytes.Index(p, []byte("IDAT")) - 4
	trns := append([]byte{0, 0, 0, 2}, "tRNS\x00\x00"...)
	trns = binary.BigEndian.AppendUint32(trns, crc32.ChecksumIEEE(trns[4:]))
	clear := append(append(append([]byte{}, p[:at]...), trns...), p[at:]...)
	if m, err := png.Decode(bytes.NewReader(clear)); err != nil {
		t.Fatal(err)
	} else if _, wide := m.(*image.NRGBA64); !wide {
		t.Fatalf("the test's picture unpacks to %T", m)
	}
	for _, b := range [][]byte{p, clear} {
		if _, err := DIB(b, 199); !errors.Is(err, ErrTooLarge) {
			t.Error("over half the pixels:", err)
		}
		if _, err := DIB(b, 200); err != nil {
			t.Error(err)
		}
	}
}

// Every way a PNG holds its colours comes out as the same picture: red, green, half blue over white, nothing.
func TestDIB(t *testing.T) {
	px := []color.NRGBA{{255, 0, 0, 255}, {0, 255, 0, 255}, {0, 0, 255, 128}, {9, 9, 9, 0}}
	want := [][3]byte{{0, 0, 255}, {0, 255, 0}, {255, 127, 127}, {255, 255, 255}} // blue, green, red
	r := image.Rect(0, 0, 1, 4)
	n, n64, pal := image.NewNRGBA(r), image.NewNRGBA64(r), image.NewPaletted(r, color.Palette{px[0], px[1], px[2], px[3]})
	for y, c := range px {
		n.Set(0, y, c)
		n64.Set(0, y, c)
		pal.SetColorIndex(0, y, uint8(y))
	}
	for name, m := range map[string]image.Image{"nrgba": n, "nrgba64": n64, "paletted": pal} {
		b, err := DIB(enc(t, m), 100)
		if err != nil || len(b) != 40+4*4 || binary.LittleEndian.Uint32(b[4:]) != 1 || binary.LittleEndian.Uint32(b[8:]) != 4 || b[14] != 24 {
			t.Fatal(name, err, len(b))
		}
		for y := range px {
			got := b[40+4*(3-y):][:3] // the bottom row first
			for k := range got {
				if d := int(got[k]) - int(want[y][k]); d < -1 || d > 1 {
					t.Errorf("%s row %d: %v, want %v", name, y, got, want[y])
				}
			}
		}
	}
	op := image.NewRGBA(image.Rect(0, 0, 5, 1)) // opaque: Go reads it back as RGBA; a row of 15 bytes is filled to 16
	for x := 0; x < 5; x++ {
		op.Set(x, 0, color.RGBA{byte(x), 20, 30, 255})
	}
	if b, err := DIB(enc(t, op), 100); err != nil || len(b) != 56 || !bytes.Equal(b[40+12:], []byte{30, 20, 4, 0}) {
		t.Error("an opaque picture", err, b)
	}
	g := image.NewGray(image.Rect(0, 0, 2, 1))
	g.Pix = []byte{7, 200}
	if b, err := DIB(enc(t, g), 100); err != nil || !bytes.Equal(b[40:46], []byte{7, 7, 7, 200, 200, 200}) {
		t.Error("a grey picture", err, b)
	}
}

// The size is judged before anything is unpacked: a header alone is enough to be refused.
func TestDIBRefuses(t *testing.T) {
	head := func(w, h uint32, depth, kind byte) []byte {
		d := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte("IHDR"), w), h)
		d = append(d, depth, kind, 0, 0, 0)
		b := binary.BigEndian.AppendUint32([]byte("\x89PNG\r\n\x1a\n"), 13)
		return binary.BigEndian.AppendUint32(append(b, d...), crc32.ChecksumIEEE(d))
	}
	for name, c := range map[string]struct {
		in   []byte
		want error
	}{
		"empty": {nil, ErrNotPNG}, "a JPEG": {[]byte("\xff\xd8\xff\xe0 and so on"), ErrNotPNG},
		"one row too many":          {head(100, 11, 8, 6), ErrTooLarge},
		"a bomb":                    {head(60000, 60000, 1, 0), ErrTooLarge},
		"16 bits, over the half":    {head(100, 6, 16, 6), ErrTooLarge},
		"the header and no picture": {head(10, 10, 8, 6), ErrNotPNG},
	} {
		if _, err := DIB(c.in, 1000); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	whole := enc(t, image.NewNRGBA(image.Rect(0, 0, 20, 20)))
	if _, err := DIB(whole[:len(whole)-20], 1000); !errors.Is(err, ErrNotPNG) {
		t.Errorf("cut short: %v", err)
	}
}

func TestUnits(t *testing.T) {
	if u, err := Units([]byte("Γειά\t😀\r\n"), 9); err != nil || string(utf16.Decode(u)) != "Γειά\t😀\r\n" {
		t.Error(err, u)
	}
	for in, want := range map[string]error{"": ErrText, "a\x00b": ErrText, "a\x1bb": ErrText, "\xff": ErrText, "\xed\xa0\x80": ErrText,
		strings.Repeat("a", 11): ErrTooLarge, strings.Repeat("😀", 6): ErrTooLarge, strings.Repeat("a", 31): ErrTooLarge} {
		if _, err := Units([]byte(in), 10); !errors.Is(err, want) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if u, err := Units([]byte(strings.Repeat("ω", 1_000_000)), 1_000_000); err != nil || len(u) != 1_000_000 {
		t.Error("a million", err)
	}
}
