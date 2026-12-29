// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"testing"
	"unicode/utf16"
)

func TestFieldText(t *testing.T) {
	for in, want := range map[string]string{
		"Καλημέρα, 123":      "Καλημέρα, 123",
		"a\nb\rc\r\nd\n\ne":  "a\r\nb\r\nc\r\nd\r\n\r\ne",
		"a\tb\x00c\x08\x7fd": "a\tbcd",
		"\x00":               "",
		"":                   "",
	} {
		got, rest := FieldText(0, utf16.Encode([]rune(in)))
		if s := string(utf16.Decode(got)); s != want || rest != 0 {
			t.Errorf("%q: %q, rest %x, want %q", in, s, rest, want)
		}
	}
}

// The page cuts a long text every 256 units, also through a character of two units.
func TestFieldTextCutThroughACharacter(t *testing.T) {
	const want = "ab\U0001F600cd\U0001F680"
	u := utf16.Encode([]rune(want))
	for size := 1; size <= len(u); size++ {
		var got []uint16
		var high uint16
		for at := 0; at < len(u); at += size {
			var x []uint16
			x, high = FieldText(high, u[at:min(at+size, len(u))])
			if n := len(x); n > 0 && x[n-1]&0xFC00 == 0xD800 {
				t.Errorf("pieces of %d: half a character was given out", size)
			}
			got = append(got, x...)
		}
		if s := string(utf16.Decode(got)); s != want || high != 0 {
			t.Errorf("pieces of %d: %q, rest %x", size, s, high)
		}
	}
	if x, _ := FieldText(0xD83D, []uint16{'x'}); len(x) != 1 || x[0] != 'x' {
		t.Errorf("a half without its other half: %x", x)
	}
}

// The cut falls between a CR and its LF. One line end, not two.
func TestFieldTextCutThroughALineEnd(t *testing.T) {
	for in, want := range map[string]string{
		"one\r\ntwo":         "one\r\ntwo",
		"one\r\n\r\ntwo\r\n": "one\r\n\r\ntwo\r\n",
		"one\r\rtwo\n\nx\r":  "one\r\n\r\ntwo\r\n\r\nx\r\n",
	} {
		u := utf16.Encode([]rune(in))
		for size := 1; size <= len(u); size++ {
			var got []uint16
			var carry uint16
			for at := 0; at < len(u); at += size {
				var x []uint16
				x, carry = FieldText(carry, u[at:min(at+size, len(u))])
				got = append(got, x...)
			}
			if s := string(utf16.Decode(got)); s != want {
				t.Errorf("%q in pieces of %d: %q, want %q", in, size, s, want)
			}
		}
	}
}
