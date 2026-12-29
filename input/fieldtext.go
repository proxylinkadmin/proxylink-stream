// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

// FieldText: a text message as a rich text field wants it in one piece: each line end is one CR LF, and
// the control characters that are keys and not text are left out (a 0 would end the text there). The page cuts
// a long text by units, also through a character of two and between a CR and its LF. carry: what the message
// before ended with, the first half of such a character or a CR, 0 for neither. rest: the same for the next one.
func FieldText(carry uint16, units []uint16) (text []uint16, rest uint16) {
	if carry&0xFC00 == 0xD800 && len(units) > 0 && units[0]&0xFC00 == 0xDC00 {
		text = append(text, carry)
	}
	before := carry
	for i, u := range units {
		switch {
		case u == '\n' && before == '\r': // the CR gave the line end
		case u == '\n' || u == '\r':
			text = append(text, '\r', '\n')
		case u < 0x20 && u != '\t' || u == 0x7F:
		case u&0xFC00 == 0xD800 && i == len(units)-1:
			rest = u
		default:
			text = append(text, u)
		}
		before = u
	}
	if before == '\r' {
		rest = '\r'
	}
	return text, rest
}
