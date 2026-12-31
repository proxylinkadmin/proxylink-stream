// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"strings"
	"testing"
	"time"
)

// What counts as something a person did themselves (OwnActs): whatever could make a program paste or copy. A guest's proof
// of their own copy ends with it (streamer/guestclip.go).
func TestWhatCountsAsAPersonsOwnAct(t *testing.T) {
	again := func(code string) Event { e := key(code, true); e.Flags |= FlagRepeat; return e }
	for _, c := range []struct {
		what string
		ev   Event
		is   bool
		down string // what this PC holds down for them already
	}{
		{"a key", key("KeyV", true), true, ""}, {"it comes up", key("KeyV", false), true, "KeyV"}, {"Space comes up", key("Space", false), true, "Space"},
		{"C", key("KeyC", true), true, ""}, {"C comes up", key("KeyC", false), false, "KeyC"}, {"X comes up", key("KeyX", false), false, "KeyX"},
		{"Ctrl comes up", key("ControlLeft", false), false, "ControlLeft"}, {"right Ctrl comes up", key("ControlRight", false), false, "ControlRight"},
		{"a held C", again("KeyC"), false, "ControlLeft KeyC"}, {"a held X", again("KeyX"), false, "ControlRight KeyX"},
		{"a held Ctrl", again("ControlLeft"), false, "ControlLeft"}, {"a held right Ctrl", again("ControlRight"), false, "ControlRight"},
		{"another held key", again("KeyV"), true, "KeyV"},
		{"a C that is called held and is not", again("KeyC"), true, "ControlLeft"}, {"an X that is called held and is not", again("KeyX"), true, "ControlLeft KeyC"},
		{"a held C without its Ctrl", again("KeyC"), true, "KeyC"}, {"a held X with Ctrl and Alt", again("KeyX"), true, "ControlLeft AltLeft KeyX"},
		{"a Ctrl that is called held and is not", again("ControlLeft"), true, ""},
		{"a click", Event{Kind: KindButton, Down: true}, true, ""}, {"the button comes up", Event{Kind: KindButton}, true, ""}, {"the wheel", Event{Kind: KindWheel, DY: 1}, true, ""},
		{"a text", Event{Kind: KindText, Units: []uint16{'x'}}, true, ""}, {"a paste", Event{Kind: KindClipPut}, true, ""}, {"a paste of files", Event{Kind: KindClipFiles}, true, ""},
		{"the mouse moves", Event{Kind: KindMove}, false, ""}, {"a question for the clipboard", Event{Kind: KindClipGet}, false, ""}, {"their page lets go: what comes up counts by itself", Event{Kind: KindRelease}, false, ""},
	} {
		a := &Applier{held: map[Key]time.Time{}}
		for _, code := range strings.Fields(c.down) {
			e := key(code, true)
			a.held[Key{e.Scan, e.Extended()}] = time.Now()
		}
		if a.did(c.ev); (a.OwnActs() == 1) != c.is {
			t.Errorf("%s: %d, want counted: %v", c.what, a.OwnActs(), c.is)
		}
	}
}

// What comes up without a message of its own counts too, for the person and for the others: a click on X ends when the button
// comes up, whoever lets go of it. What a copy is made of does not.
func TestWhatIsLetGoForAPersonCounts(t *testing.T) {
	for _, c := range []struct {
		what   string
		holds  string // a key, or "" for the mouse's button
		counts bool
	}{{"a button", "", true}, {"Space", "Space", true}, {"Shift", "ShiftLeft", true}, {"Ctrl", "ControlLeft", false}, {"C", "KeyC", false}} {
		for how, lets := range map[string]func(r *room, g *guy){
			"their page":        func(_ *room, g *guy) { g.send(Event{Kind: KindRelease}) },
			"the server":        func(_ *room, g *guy) { g.app.LetGo(ReasonServerRelease) },
			"another person":    func(_ *room, g *guy) { g.app.takeAway() },
			"a long silence":    func(r *room, g *guy) { r.pass(HoldLimit + time.Second); g.app.Tick(r.now) },
			"a changed picture": func(_ *room, g *guy) { g.app.checkDesktop(time.Time{}); g.app.releaseAll(ReasonDesktopChange) },
		} {
			r := newRoom(t, guest, member)
			g, m := r.all[0], r.all[1]
			r.pass(4 * time.Second)
			if c.holds == "" {
				g.button(true, 5)
			} else {
				g.down(c.holds)
			}
			own, acts := g.app.OwnActs(), m.app.OthersActs()
			if lets(r, g); g.app.Held() != 0 || (g.app.OwnActs() > own) != c.counts || (m.app.OthersActs() > acts) != c.counts {
				t.Errorf("%s, let go by %s: held %d, own %d to %d, for the others %d to %d; want counted: %v", c.what, how, g.app.Held(), own, g.app.OwnActs(), acts, m.app.OthersActs(), c.counts)
			}
		}
	}
}
