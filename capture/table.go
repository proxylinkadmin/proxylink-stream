// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import "github.com/proxylinkadmin/proxylink-stream/screens"

// Found is one screen as the PC's capture listed it. Name is Windows' own
// name of it and never leaves the PC.
type Found struct {
	Name       string
	X, Y, W, H int32
	Rotated    bool
}

// Named is a listed screen with the names it stands for on the PC (more than
// one when screens show the same rectangle: duplicate mode).
type Named struct {
	screens.Output
	Names []string
}

// Table gives screens their ids for as long as the PC's process lives, so a
// screen that comes back gets its id back. Not safe for concurrent use.
type Table struct {
	ids  map[string]uint8
	seen map[uint8]uint64 // when each id's screen was last listed
	tick uint64
}

// id: the id of name. A new name takes the lowest id never given; when all
// sixteen were given, the id of the name absent longest (present: the names
// listed now, which keep theirs). 0 = none is free.
func (t *Table) id(name string, present map[string]bool) uint8 {
	if t.ids == nil {
		t.ids, t.seen = map[string]uint8{}, map[uint8]uint64{}
	}
	if id, ok := t.ids[name]; ok {
		t.seen[id] = t.tick
		return id
	}
	used := map[uint8]string{}
	for n, id := range t.ids {
		used[id] = n
	}
	pick := uint8(0)
	for id := uint8(1); id <= screens.MaxOutputs; id++ {
		if _, ok := used[id]; !ok {
			pick = id
			break
		}
	}
	if pick == 0 {
		var oldest uint64
		for id := uint8(1); id <= screens.MaxOutputs; id++ {
			if present[used[id]] {
				continue
			}
			if pick == 0 || t.seen[id] < oldest {
				pick, oldest = id, t.seen[id]
			}
		}
		if pick == 0 {
			return 0
		}
		delete(t.ids, used[pick])
	}
	t.ids[name] = pick
	t.seen[pick] = t.tick
	return pick
}

// Build makes the list from what the capture found, in the order found.
//
//   - a screen whose size or place cannot be sent is left out;
//   - screens with the same rectangle are one entry (duplicate mode), under
//     the first one's id;
//   - a screen that overlaps one already taken, without being the same
//     rectangle, is left out;
//   - at most MaxOutputs;
//   - the main screen is the one at (0,0); when none is there, the first.
//
// nil when nothing can be listed.
func (t *Table) Build(found []Found) []Named {
	t.tick++
	present := map[string]bool{}
	for _, f := range found {
		present[f.Name] = true
	}
	var out []Named
next:
	for _, f := range found {
		if f.Name == "" || f.W < 2 || f.H < 2 || f.W > screens.MaxSide || f.H > screens.MaxSide ||
			f.X < -32768 || f.X > 32767 || f.Y < -32768 || f.Y > 32767 {
			continue
		}
		o := screens.Output{X: f.X, Y: f.Y, W: f.W, H: f.H, Cannot: f.Rotated}
		for i := range out {
			if out[i].X == o.X && out[i].Y == o.Y && out[i].W == o.W && out[i].H == o.H {
				out[i].Names = append(out[i].Names, f.Name)
				continue next
			}
			if screens.Overlap(out[i].Output, o) {
				continue next
			}
		}
		if len(out) == screens.MaxOutputs {
			continue
		}
		if o.ID = t.id(f.Name, present); o.ID == 0 {
			continue
		}
		out = append(out, Named{Output: o, Names: []string{f.Name}})
	}
	if len(out) == 0 {
		return nil
	}
	main := 0
	for i := range out {
		if out[i].X == 0 && out[i].Y == 0 {
			main = i
			break
		}
	}
	out[main].Main = true
	return out
}

// Outputs: the list without the names.
func Outputs(n []Named) []screens.Output {
	if len(n) == 0 {
		return nil
	}
	o := make([]screens.Output, len(n))
	for i := range n {
		o[i] = n[i].Output
	}
	return o
}

// Pick: which screen to show for a wish. want 0 is "the main screen" (every
// session's start). A wish that is not listed or cannot be shown gives the
// main screen and lost = true. ok is false only for an empty list.
func Pick(list []Named, want uint8) (n Named, lost, ok bool) {
	var main *Named
	for i := range list {
		if list[i].Main {
			main = &list[i]
		}
		if want != 0 && list[i].ID == want && !list[i].Cannot {
			return list[i], false, true
		}
	}
	if main == nil {
		return Named{}, false, false
	}
	return *main, want != 0, true
}

// Holds: does the entry stand for this name?
func (n Named) Holds(name string) bool {
	for _, x := range n.Names {
		if x == name {
			return true
		}
	}
	return false
}
