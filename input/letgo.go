// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

// What the technician held when a support worker ended without letting go of it: a crash, a kill, a hang.
// Windows keeps a key or a button down when its sender is gone, and the PC is then not usable: every click
// is a Ctrl click. The support service runs `let-go` then (cmd/streamer), one short process in the person's
// Windows session, and that is all it does. The support tool has the same list for the end of the service
// itself (its letgo.go): keep them the same.
//
// Windows does not say who holds a key. So one that the person, or a technician in another program, holds in
// that very moment is let go of too.

// HeldKey is a key or a button that changes what the next click or key does.
type HeldKey struct {
	Name string
	VK   int // to ask Windows about it

	Scan uint16 // a key: its scan code
	Ext  bool

	Button uint32 // a mouse button: the flag of its "up"
	Data   uint32 // and which of the two side buttons

	Menu bool // let go of alone, it opens a menu
}

var heldKeys = []HeldKey{
	{Name: "left button", VK: 0x01, Button: 0x0004},
	{Name: "right button", VK: 0x02, Button: 0x0010},
	{Name: "middle button", VK: 0x04, Button: 0x0040},
	{Name: "side button 1", VK: 0x05, Button: 0x0100, Data: 1},
	{Name: "side button 2", VK: 0x06, Button: 0x0100, Data: 2},
	// the right Alt before the left Ctrl: on a layout with AltGr Windows lets go of that Ctrl with it
	{Name: "right Alt", VK: 0xA5, Scan: 0x38, Ext: true, Menu: true},
	{Name: "left Alt", VK: 0xA4, Scan: 0x38, Menu: true},
	{Name: "left Win", VK: 0x5B, Scan: 0x5B, Ext: true, Menu: true},
	{Name: "right Win", VK: 0x5C, Scan: 0x5C, Ext: true, Menu: true},
	{Name: "left Shift", VK: 0xA0, Scan: 0x2A},
	{Name: "right Shift", VK: 0xA1, Scan: 0x36},
	{Name: "left Ctrl", VK: 0xA2, Scan: 0x1D},
	{Name: "right Ctrl", VK: 0xA3, Scan: 0x1D, Ext: true},
}

// Keyboard is Windows' input, as far as this needs it.
type Keyboard interface {
	Down(vk int) bool
	// Nothing sends a key that means nothing, down and up: Windows then opens no menu for Alt or Win.
	Nothing() error
	Up(k HeldKey) error
}

// LetGoOf lets go of everything in heldKeys that is down, and of nothing else. n: how many. err: the first
// refusal; the others are tried all the same.
func LetGoOf(kb Keyboard) (n int, err error) {
	for _, k := range heldKeys {
		if !kb.Down(k.VK) {
			continue
		}
		if k.Menu {
			_ = kb.Nothing()
		}
		if e := kb.Up(k); e == nil {
			n++
		} else if err == nil {
			err = e
		}
	}
	return n, err
}
