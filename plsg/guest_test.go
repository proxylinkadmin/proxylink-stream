// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package plsg

import (
	"strings"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// The word `guest`: exactly three lists, whole; files and the clipboard both or neither.
func TestGuestLists(t *testing.T) {
	for list, want := range map[string]grant.Rights{
		"screen,guest":                       grant.View | grant.Guest,
		"screen,input,guest":                 grant.View | grant.Input | grant.Guest,
		"screen,input,files,clipboard,guest": grant.View | grant.Input | grant.Files | grant.ClipToPC | grant.ClipFromPC | grant.Guest,
	} {
		k := newKit(t)
		f := k.startInput(t, make([]byte, 32))
		f.Rights = strings.Split(list, ",")
		g, err := Verify(k.pub(), k.sign(f), k.expect(grant.Start))
		if err != nil || g.Rights != want {
			t.Fatalf("%s: %v %v", list, g.Rights, err)
		}
		if v2 := g.Version == V2; v2 != strings.Contains(list, "input") {
			t.Fatalf("%s is a %s", list, g.Version)
		}
		if _, err := OpenKey(g, k.box); (err == nil) != strings.Contains(list, "input") {
			t.Fatalf("%s: the key: %v", list, err)
		}
	}
	for _, list := range []string{
		"guest", "guest,screen", "guest,screen,input", "screen,guest,input", "input,guest",
		"screen,guest,guest", "screen,input,guest,guest", "screen,guest,screen",
		"screen,input,files,guest", "screen,input,clipboard,guest", "screen,input,clipboard,files,guest", "screen,files,clipboard,guest",
		"screen,input,files,clipboard,guest,guest", "screen,input,files,files,clipboard,guest", "screen,input,files,guest,clipboard", "guest,screen,input,files,clipboard",
		"screen,input,guest,files", "screen,input,guest,clipboard", "screen,guest,files", "screen,files,guest",
		"screen,Guest", "screen,guest,", "screen, guest", "screen,input,guest,admin",
	} {
		k := newKit(t)
		f := k.startInput(t, make([]byte, 32))
		f.Rights = strings.Split(list, ",")
		if g, err := Verify(k.pub(), k.sign(f), k.expect(grant.Start)); err == nil {
			t.Fatalf("%s is taken: %v", list, g.Rights)
		}
	}
}

// A renewal that takes the word away, or brings it, is another person's rights.
func TestGuestIsPartOfTheRightsARenewalMustKeep(t *testing.T) {
	member, guest := grant.View|grant.Input, grant.View|grant.Input|grant.Guest
	if grant.RenewKeeps(member, guest) == nil || grant.RenewKeeps(guest, member) == nil || grant.RenewKeeps(guest, guest) != nil {
		t.Fatal("a renewal may change whether somebody is a guest")
	}
	more := guest | grant.Files | grant.ClipToPC | grant.ClipFromPC
	if grant.RenewKeeps(guest, more) == nil || grant.RenewKeeps(more, guest) == nil || grant.RenewKeeps(more, more) != nil {
		t.Fatal("a renewal may give a guest files, or take them, without a new session")
	}
}
