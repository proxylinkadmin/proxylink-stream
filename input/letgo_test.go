// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"slices"
	"testing"
)

type fakeKeyboard struct {
	down map[int]bool
	did  []string
	no   string // Windows refuses this one
}

func (k *fakeKeyboard) Down(vk int) bool { return k.down[vk] }
func (k *fakeKeyboard) Nothing() error   { k.did = append(k.did, "nothing"); return nil }
func (k *fakeKeyboard) Up(h HeldKey) error {
	if h.Name == k.no {
		return errors.New("refused")
	}
	k.did = append(k.did, h.Name)
	return nil
}

func TestLetGoOfWhatIsDownAndNothingElse(t *testing.T) {
	for name, row := range map[string]struct {
		down []int
		no   string
		want []string
	}{
		"nothing is held":         {nil, "", nil},
		"an ordinary key":         {[]int{'A'}, "", nil},
		"a button and a key":      {[]int{0x01, 0xA2}, "", []string{"left button", "left Ctrl"}},
		"Win opens no Start":      {[]int{0x5B}, "", []string{"nothing", "left Win"}},
		"AltGr before its Ctrl":   {[]int{0xA2, 0xA5}, "", []string{"nothing", "right Alt", "left Ctrl"}},
		"one refusal, the others": {[]int{0x01, 0xA2}, "left button", []string{"left Ctrl"}},
	} {
		kb := &fakeKeyboard{down: map[int]bool{}, no: row.no}
		for _, vk := range row.down {
			kb.down[vk] = true
		}
		n, err := LetGoOf(kb)
		if !slices.Equal(kb.did, row.want) || (err != nil) != (row.no != "") {
			t.Errorf("%s: %q, %d, %v", name, kb.did, n, err)
		}
	}
}
