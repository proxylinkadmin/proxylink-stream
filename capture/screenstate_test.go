// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// rig drives screenState the way the Windows worker does: list, ask what to
// build, say what was built, hand out a picture.
type rig struct {
	t     *testing.T
	s     screenState
	found []Found
	built int // rebuilds made because the state asked
	fail  map[string]bool
}

func scr(name string, x, w int32) Found {
	return Found{Name: name, X: x, Y: 0, W: w, H: 1080}
}

func metricsOf(found []Found) [5]int32 {
	m := [5]int32{int32(len(found))}
	for _, f := range found {
		if f.X < m[1] {
			m[1] = f.X
		}
		m[3] += f.W
	}
	return m
}

// build: what a backend does with a target: the named screen when it is
// there, else the one at (0,0), else the first.
func (r *rig) build(name string) (string, rect) {
	pick := -1
	for i, f := range r.found {
		if name != "" && f.Name == name && !r.fail[name] {
			pick = i
			break
		}
	}
	if pick < 0 {
		for i, f := range r.found {
			if f.X == 0 && f.Y == 0 {
				pick = i
				break
			}
		}
	}
	if pick < 0 {
		pick = 0
	}
	f := r.found[pick]
	return f.Name, rect{f.X, f.Y, f.W, f.H}
}

func newRig(t *testing.T, found ...Found) *rig {
	r := &rig{t: t, found: found, fail: map[string]bool{}}
	r.s.enumerated(found, true, metricsOf(found))
	r.s.builtAs(r.build(""))
	return r
}

// step: one call of the worker's Next that hands out a picture.
func (r *rig) step() screens.View {
	if r.s.stale() {
		r.built++
		name, _ := r.s.target()
		r.s.builtAs(r.build(name))
	}
	r.s.picture()
	return r.s.view
}

func (r *rig) list(found ...Found) {
	r.found = found
	r.s.enumerated(found, true, metricsOf(found))
}

func id(v screens.View, t *testing.T, x int32) uint8 {
	for _, o := range v.List {
		if o.X == x {
			return o.ID
		}
	}
	t.Fatalf("no screen at x %d in %+v", x, v.List)
	return 0
}

func TestEveryCapturerStartsOnTheMainScreen(t *testing.T) {
	r := newRig(t, scr("start-L", -1920, 1920), scr("start-M", 0, 1920), scr("start-R", 1920, 1920))
	v := r.step()
	if !v.OK || v.Epoch != 1 || !v.Main || v.Lost || v.Served != 0 || v.X != 0 || v.W != 1920 || len(v.List) != 3 || v.Monitors != 3 {
		t.Fatalf("%+v", v)
	}
	if v.Shown != id(v, t, 0) || r.built != 0 {
		t.Fatalf("shown %d, rebuilds %d", v.Shown, r.built)
	}
	// more pictures: nothing moves
	if w := r.step(); w.Epoch != 1 || w.ListSeq != v.ListSeq {
		t.Fatalf("%+v", w)
	}
}

// A wish belongs to one capturer. The next one (the next session's) starts on
// the main screen again, and the screens keep their ids.
func TestAWishDoesNotOutliveItsCapturer(t *testing.T) {
	a := newRig(t, scr("sess-M", 0, 1920), scr("sess-R", 1920, 1920))
	v := a.step()
	right := id(v, t, 1920)
	a.s.wish(right, 1)
	if v = a.step(); v.Shown != right || v.Main {
		t.Fatalf("%+v", v)
	}
	b := newRig(t, scr("sess-M", 0, 1920), scr("sess-R", 1920, 1920))
	w := b.step()
	if !w.Main || w.Shown == right || w.Epoch != 1 || w.Served != 0 {
		t.Fatalf("the next capturer starts on %+v", w)
	}
	if id(w, t, 1920) != right {
		t.Fatal("the screen has another id in the next session")
	}
}

func TestAWishIsAnsweredWithItsFirstPicture(t *testing.T) {
	r := newRig(t, scr("ask-M", 0, 1920), scr("ask-R", 1920, 1920))
	v := r.step()
	right := id(v, t, 1920)
	r.s.wish(right, 7)
	if r.s.view.Epoch != 1 || r.s.view.Served != 0 {
		t.Fatal("the view moved before a picture of the new screen")
	}
	v = r.step()
	if v.Epoch != 2 || v.Served != 7 || v.Shown != right || v.Main || v.Lost || v.X != 1920 || r.built != 1 {
		t.Fatalf("%+v, rebuilds %d", v, r.built)
	}
	// the same wish again (the same sequence number) does nothing
	r.s.wish(right, 7)
	if v = r.step(); v.Epoch != 2 || r.built != 1 {
		t.Fatalf("%+v", v)
	}
	// the screen already shown: answered, nothing built, no new epoch
	r.s.wish(right, 8)
	if v = r.step(); v.Epoch != 2 || v.Served != 8 || v.Lost || r.built != 1 {
		t.Fatalf("%+v, rebuilds %d", v, r.built)
	}
	// back to the main screen
	r.s.wish(0, 9)
	if v = r.step(); v.Epoch != 3 || v.Served != 9 || !v.Main || v.Lost {
		t.Fatalf("%+v", v)
	}
}

func TestAWishThatCannotBeMet(t *testing.T) {
	r := newRig(t, scr("no-M", 0, 1920), scr("no-R", 1920, 1920), Found{Name: "no-T", X: -1080, W: 1080, H: 1920, Rotated: true})
	v := r.step()
	turned := id(v, t, -1080)
	// an id that is not listed, while the main screen is shown: answered as lost, nothing built
	r.s.wish(15, 1)
	if v = r.step(); v.Served != 1 || !v.Lost || v.Epoch != 1 || r.built != 0 || !v.Main {
		t.Fatalf("%+v", v)
	}
	// a turned screen
	r.s.wish(turned, 2)
	if v = r.step(); v.Served != 2 || !v.Lost || v.Epoch != 1 || !v.Main {
		t.Fatalf("%+v", v)
	}
	// from the right screen, a wish that cannot be met ends on the main one
	right := id(v, t, 1920)
	r.s.wish(right, 3)
	if v = r.step(); v.Shown != right || v.Lost {
		t.Fatalf("%+v", v)
	}
	r.s.wish(15, 4)
	if v = r.step(); !v.Main || !v.Lost || v.Served != 4 || v.Epoch != 3 {
		t.Fatalf("%+v", v)
	}
	if r.s.want != 0 {
		t.Fatal("the wish that could not be met is still held")
	}
}

// The backend cannot build the wished screen (Windows refuses to duplicate
// it): the main screen is built, the wish is answered as lost, and the epoch
// moves so the session's side ends its wait.
func TestAScreenThatCannotBeBuilt(t *testing.T) {
	r := newRig(t, scr("fail-M", 0, 1920), scr("fail-R", 1920, 1920))
	v := r.step()
	r.fail["fail-R"] = true
	r.s.wish(id(v, t, 1920), 1)
	v = r.step()
	if !v.Main || !v.Lost || v.Served != 1 || v.Epoch != 2 || r.s.want != 0 {
		t.Fatalf("%+v want %d", v, r.s.want)
	}
}

func TestTheShownScreenGoesAway(t *testing.T) {
	r := newRig(t, scr("gone-M", 0, 1920), scr("gone-R", 1920, 2560))
	v := r.step()
	r.s.wish(id(v, t, 1920), 1)
	v = r.step()
	seq := v.ListSeq
	r.list(scr("gone-M", 0, 1920))
	v = r.step()
	if !v.Main || !v.Lost || v.Epoch != 3 || v.Served != 1 || v.ListSeq == seq || len(v.List) != 1 || v.W != 1920 {
		t.Fatalf("%+v", v)
	}
	// it comes back: the list grows, the picture stays on the main screen
	r.list(scr("gone-M", 0, 1920), scr("gone-R", 1920, 2560))
	if w := r.step(); w.Epoch != 3 || !w.Main || len(w.List) != 2 || w.ListSeq == v.ListSeq {
		t.Fatalf("%+v", w)
	}
}

// The same as Windows does it: Desktop Duplication breaks when the screens change and builds ITSELF again, by the
// name it was given, before the list is looked at. The screen that went away and came back is not shown again:
// the wish was given up, and nobody asked for it since (seen on Windows).
func TestAScreenThatComesBackIsNotShownByTheDuplicationItself(t *testing.T) {
	r := newRig(t, scr("dup-M", 0, 1920), scr("dup-R", 1920, 1920))
	v := r.step()
	right := id(v, t, 1920)
	r.s.wish(right, 1)
	r.s.stale()
	target, _ := r.s.target()
	itself := func(found ...Found) screens.View { // dxgi's rebuild inside next, then its first picture (paths.next)
		r.found = found
		name, at := r.build(target)
		target = keptTarget(target, name)
		if name != r.s.built || at != r.s.builtRect {
			r.s.builtAs(name, at)
		}
		r.s.picture()
		r.list(found...)
		return r.step()
	}
	both := []Found{scr("dup-M", 0, 1920), scr("dup-R", 1920, 1920)}
	if v = itself(both...); v.Shown != right || target != "dup-R" {
		t.Fatalf("the wished screen: %+v, target %q", v, target)
	}
	if v = itself(both...); v.Shown != right { // a desktop switch: the screen is there, and stays
		t.Fatalf("after a rebuild with nothing gone: %+v", v)
	}
	if v = itself(both[0]); !v.Main || !v.Lost {
		t.Fatalf("the screen is gone: %+v", v)
	}
	if v = itself(both...); r.s.built != "dup-M" || !v.Main || v.Shown == right || len(v.List) != 2 {
		t.Fatalf("the screen that came back is in the picture and nobody asked: %q, %+v", r.s.built, v)
	}
}

// The duplication went to a screen that is not listed yet: no number at first, the right one with the list.
func TestAScreenShownBeforeItWasListedGetsItsNumber(t *testing.T) {
	r := newRig(t, scr("late-A", 0, 1920))
	v := r.step()
	r.found = []Found{scr("late-B", 0, 1920)} // A is gone, B has its place
	r.s.builtAs(r.build(""))
	r.s.picture()
	if w := r.s.view; w.Shown != 0 || w.Epoch != v.Epoch+1 {
		t.Fatalf("before the list: %+v", w)
	}
	r.list(r.found...)
	w := r.step()
	if w.Shown != id(w, t, 0) || w.Shown == v.Shown || !w.Main || w.Epoch != v.Epoch+2 || r.built != 0 {
		t.Fatalf("after the list: %+v", w)
	}
	if again := r.step(); again.Epoch != w.Epoch {
		t.Fatalf("said twice: %+v", again)
	}
}

// The MAIN monitor is unplugged while it is shown: the other one becomes the
// screen at (0,0), often with the same size. The picture is of another
// screen: the epoch moves although the rectangle reads the same.
func TestTheMainScreenIsReplacedByAnotherOfTheSameSize(t *testing.T) {
	r := newRig(t, scr("swap-A", 0, 1920), scr("swap-B", 1920, 1920))
	v := r.step()
	was := v.Shown
	r.list(scr("swap-B", 0, 1920))
	v = r.step()
	if v.Epoch != 2 || v.Shown == was || !v.Main || v.X != 0 || v.W != 1920 || v.Monitors != 1 {
		t.Fatalf("%+v", v)
	}
	if v.Lost {
		t.Fatal("nobody had asked for a screen: nothing was lost")
	}
}

// A monitor added beside the shown one: the list changes, the picture does not.
func TestAScreenAddedBesideChangesTheListOnly(t *testing.T) {
	r := newRig(t, scr("add-M", 0, 1920))
	v := r.step()
	r.list(scr("add-M", 0, 1920), scr("add-R", 1920, 1920))
	w := r.step()
	if w.Epoch != v.Epoch || w.ListSeq == v.ListSeq || len(w.List) != 2 || w.Monitors != 2 || r.built != 0 {
		t.Fatalf("%+v, rebuilds %d", w, r.built)
	}
}

// The shown screen moved to another place (the main screen changed): the
// epoch moves. A new size at the same place does not: that is a resize.
func TestPlaceMovesTheEpochSizeDoesNot(t *testing.T) {
	r := newRig(t, scr("mv-M", 0, 1920), scr("mv-R", 1920, 1920))
	v := r.step()
	r.s.wish(id(v, t, 1920), 1)
	v = r.step()
	e := v.Epoch
	// the same screen at another size (the backend built itself again for the mode change)
	r.found = []Found{scr("mv-M", 0, 1920), scr("mv-R", 1920, 1280)}
	r.s.builtAs("mv-R", rect{1920, 0, 1280, 1080})
	r.s.enumerated(r.found, true, metricsOf(r.found))
	v = r.step()
	if v.Epoch != e || v.W != 1280 {
		t.Fatalf("a new size moved the epoch: %+v", v)
	}
	// the main screen got wider: the shown one now starts at 2560
	r.list(scr("mv-M", 0, 2560), scr("mv-R", 2560, 1280))
	v = r.step()
	if v.Epoch != e+1 || v.X != 2560 || v.Lost || r.built != 2 {
		t.Fatalf("%+v, rebuilds %d", v, r.built)
	}
}

// A screen the list leaves out (it overlaps another) is what the backend
// shows by its own rule: one rebuild is tried for that list, not one per frame.
func TestNoRebuildStormForAScreenTheListLeavesOut(t *testing.T) {
	r := newRig(t, Found{Name: "storm-A", X: 100, Y: 100, W: 1920, H: 1080}, Found{Name: "storm-B", X: 0, Y: 0, W: 1920, H: 1080})
	// the list holds storm-A (first) and leaves storm-B out; the backend shows storm-B (at 0,0)
	for i := 0; i < 50; i++ {
		r.step()
	}
	if r.built > 1 {
		t.Fatalf("%d rebuilds", r.built)
	}
}

// Windows' numbers changed and the screens could NOT be listed. Nothing of
// the view moves, the numbers included: the applier compares the view's
// numbers with the live ones, finds them different and maps no click. Had the
// new numbers been put into the view, the old rectangle would pass the check
// under them. When a listing succeeds, the view follows.
func TestAFailedListingChangesNothingOfTheView(t *testing.T) {
	r := newRig(t, scr("err-M", 0, 1920), scr("err-R", 1920, 1920))
	v := r.step()
	m := metricsOf(r.found)
	m[0], m[3] = 1, 1920 // one monitor now, a narrower virtual screen
	r.s.enumerated(nil, false, m)
	w := r.s.view
	if w.ListSeq != v.ListSeq || w.Monitors != v.Monitors || w.VW != v.VW || len(w.List) != 2 {
		t.Fatalf("a failed listing moved the view: %+v (before %+v)", w, v)
	}
	if r.s.metrics == m {
		t.Fatal("the numbers of a failed listing were kept: the next look would not list again")
	}
	r.list(scr("err-M", 0, 1920))
	if w = r.step(); w.ListSeq == v.ListSeq || w.Monitors != 1 || w.VW != 1920 || len(w.List) != 1 {
		t.Fatalf("after a listing that worked: %+v", w)
	}
}

// The wished screen could not be built, and neither could the main one (a
// desktop switch in the middle of it): nothing was built. The backend then
// repairs itself on the screen it showed before. The wish must still be
// answered, as lost, and the epoch must move, with that next picture.
func TestAWishEndsWhenBothBuildsFailedAndTheBackendRecovered(t *testing.T) {
	r := newRig(t, scr("both-M", 0, 1920), scr("both-R", 1920, 1920))
	v := r.step()
	right := id(v, t, 1920)
	r.s.wish(right, 5)
	// the worker's step: stale, a target, and both retargets fail: no builtAs
	if !r.s.stale() {
		t.Fatal("the wish asks for no build")
	}
	if name, _ := r.s.target(); name != "both-R" {
		t.Fatalf("target %q", name)
	}
	r.s.failed()
	// the backend repaired itself in its own next() on the main screen it showed before:
	// what it shows equals what was built, so the worker says nothing new; a picture comes
	r.s.picture()
	w := r.s.view
	if w.Served != 5 || !w.Lost || w.Epoch != v.Epoch+1 || !w.Main || w.Shown != v.Shown {
		t.Fatalf("the wish did not end: %+v (before %+v)", w, v)
	}
	if r.s.want != 0 {
		t.Fatal("the wish is still held")
	}
	// and the next wish is taken as usual
	r.s.wish(right, 6)
	if w = r.step(); w.Shown != right || w.Served != 6 || w.Lost {
		t.Fatalf("%+v", w)
	}
}

// The same, but the worker never even called failed(): the picture alone ends the wish.
func TestAWishEndsWithTheNextPictureWhateverWasBuilt(t *testing.T) {
	r := newRig(t, scr("any-M", 0, 1920), scr("any-R", 1920, 1920))
	v := r.step()
	r.s.wish(id(v, t, 1920), 9)
	if !r.s.stale() {
		t.Fatal("no build asked")
	}
	r.s.picture()
	if w := r.s.view; w.Served != 9 || !w.Lost || w.Epoch == v.Epoch || r.s.want != 0 {
		t.Fatalf("%+v", w)
	}
}

func TestTheViewCarriesWindowsNumbers(t *testing.T) {
	r := newRig(t, scr("num-M", 0, 1920), scr("num-R", 1920, 2560))
	v := r.step()
	if v.Monitors != 2 || v.VX != 0 || v.VW != 4480 {
		t.Fatalf("%+v", v)
	}
	r.list(scr("num-M", 0, 1920))
	if v = r.step(); v.Monitors != 1 || v.VW != 1920 {
		t.Fatalf("%+v", v)
	}
}
