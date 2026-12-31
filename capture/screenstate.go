// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"sync"

	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// View: see screens.View.
type View = screens.View

// table: the ids live as long as the process, so a screen that comes back in
// a later session has its id again. Every session starts on the main screen
// all the same: a wish belongs to one capturer (screenState), never to this.
var (
	tableMu sync.Mutex
	table   Table
)

type rect struct{ x, y, w, h int32 }

// screenState decides which screen the capture shows. All of it is plain
// data: the Windows code tells it what it listed and built, and asks it what
// to build. Used from the capture's one thread; View is copied out under the
// capturer's own lock.
type screenState struct {
	list    []Named
	have    bool // the screens were listed at least once
	metrics [5]int32

	want    uint8  // 0: the main screen
	wantSeq uint32 // the wish's sequence number
	wantNew bool   // not acted on yet

	built     string // Windows' name of the screen the backend shows now ("" = the backend's own choice, not named)
	builtRect rect
	fresh     bool // built since the last picture
	force     bool // the next picture moves Epoch whatever it shows
	pendLost  bool
	pendServe uint32
	missed    uint32   // the list (ListSeq+1) for which a rebuild was made because the shown screen was not in it
	tried     struct { // a rebuild already made because the listed rectangle differed from the built one
		name string
		r    rect
	}

	view View
}

// enumerated: what Windows lists now, and the five numbers it was listed
// under (the monitor count and the rectangle of all screens together).
//
// ok false: the screens could not be listed this time. NOTHING of the view
// changes then, the numbers included: whoever compares the view's numbers
// with Windows' live ones finds them different and maps no click (closed),
// until a listing succeeds. The caller tries again at its next look.
func (s *screenState) enumerated(found []Found, ok bool, metrics [5]int32) {
	if !ok {
		return
	}
	same := s.have && metrics == s.metrics
	s.metrics = metrics
	tableMu.Lock()
	list := table.Build(found)
	tableMu.Unlock()
	outs := Outputs(list)
	if same && sameOutputs(outs, s.view.List) {
		s.list = list
		return
	}
	s.list, s.have = list, true
	s.view.OK = len(list) > 0
	s.view.List = outs
	s.said(metrics)
	s.view.ListSeq++
	if s.view.Epoch != 0 && s.view.Shown == 0 {
		// The picture is of a screen the list did not know when it came (Desktop Duplication went there by itself,
		// before Windows was asked). It has a number now: the next picture says it.
		if _, ok := s.shownEntry(); ok {
			s.fresh = true
		}
	}
}

// said: Windows' five numbers as the view carries them.
func (s *screenState) said(m [5]int32) {
	v := &s.view
	v.Monitors, v.VX, v.VY, v.VW, v.VH = int(m[0]), m[1], m[2], m[3], m[4]
}

func sameOutputs(a, b []screens.Output) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// wish: the session asks for the screen with this id (0 = the main one).
// seq names the wish; an older or repeated one is ignored.
func (s *screenState) wish(id uint8, seq uint32) {
	if seq == 0 || seq == s.wantSeq {
		return
	}
	s.want, s.wantSeq, s.wantNew = id, seq, true
}

func (s *screenState) entryOf(name string) (Named, bool) {
	for _, n := range s.list {
		if n.Holds(name) {
			return n, true
		}
	}
	return Named{}, false
}

func (s *screenState) mainEntry() (Named, bool) {
	n, _, ok := Pick(s.list, 0)
	return n, ok
}

// shownEntry: the listed screen the backend shows now.
func (s *screenState) shownEntry() (Named, bool) {
	if s.built == "" {
		return s.mainEntry()
	}
	return s.entryOf(s.built)
}

// target: the screen to build. name "" = the backend's own rule (the screen
// at 0,0, else the first one: every session's start, and what the capture
// did before it could choose).
func (s *screenState) target() (name string, r rect) {
	if s.want == 0 {
		return "", rect{}
	}
	n, lost, ok := Pick(s.list, s.want)
	if !ok || lost {
		s.want, s.pendLost = 0, true
		return "", rect{}
	}
	return n.Names[0], rect{n.X, n.Y, n.W, n.H}
}

// stale: must the backend be built again now? It answers a new wish (at once
// when the wished screen is the one already shown) and follows the list: the
// shown screen gone, or its rectangle another one.
func (s *screenState) stale() bool {
	if s.wantNew {
		s.wantNew = false
		cur, curOK := s.shownEntry()
		n, lost, ok := Pick(s.list, s.want)
		if !ok || (curOK && n.ID == cur.ID) {
			// already in the picture, or the wish cannot be met and the main screen is shown
			lost = lost || (!ok && s.want != 0)
			if lost {
				s.want = 0
			}
			s.view.Served, s.view.Lost = s.wantSeq, lost
			return false
		}
		s.force, s.pendServe = true, s.wantSeq
		return true
	}
	if !s.have || len(s.list) == 0 || s.built == "" {
		return false
	}
	n, ok := s.entryOf(s.built)
	if !ok {
		// The shown screen is not listed any more. One rebuild per list: a
		// screen the list leaves out for its own reasons (a seventeenth one,
		// one that overlaps another) must not start the capture again and again.
		if s.missed == s.view.ListSeq+1 {
			return false
		}
		s.missed = s.view.ListSeq + 1
		if s.want != 0 {
			s.want, s.pendLost = 0, true
		}
		return true
	}
	if r := (rect{n.X, n.Y, n.W, n.H}); r != s.builtRect && (s.tried.name != s.built || s.tried.r != r) {
		s.tried.name, s.tried.r = s.built, r
		return true
	}
	return false
}

// failed: the wished screen could not be built. The wish is given up and the
// main screen is built instead.
func (s *screenState) failed() {
	if s.want != 0 {
		s.want, s.pendLost = 0, true
	}
}

// builtAs: the backend now shows the screen Windows calls name, at r. A
// backend that could not find the wished screen shows the main one instead:
// the wish is given up here.
func (s *screenState) builtAs(name string, r rect) {
	s.built, s.builtRect, s.fresh = name, r, true
	if s.want != 0 {
		if n, ok := s.shownEntry(); !ok || n.ID != s.want {
			s.want, s.pendLost = 0, true
		}
	}
}

// picture: the backend handed out a picture. The first one after a build
// says what the view shows from here on. A wish that is still owed an answer
// is answered with this picture whatever happened to the build: when the
// wished screen and then the main one could not be built and the backend
// repaired itself on the screen it showed before, nothing was "built", and
// the wish must still end (as lost) and the epoch must still move, or the
// session would wait for it for ever.
func (s *screenState) picture() {
	if !s.fresh && !s.force && s.pendServe == 0 {
		return
	}
	s.fresh = false
	shown, ok := s.shownEntry()
	if s.want != 0 && (!ok || shown.ID != s.want) {
		s.want, s.pendLost = 0, true
	}
	id, main := uint8(0), s.want == 0
	if ok {
		id, main = shown.ID, shown.Main
	}
	v := &s.view
	r := s.builtRect
	first := v.Epoch == 0
	lost, serve, force := s.pendLost, s.pendServe, s.force
	s.force, s.pendLost, s.pendServe = false, false, 0
	if serve != 0 {
		v.Served, v.Lost = serve, lost
	}
	if !first && !force && id == v.Shown && r.x == v.X && r.y == v.Y {
		// The same screen at the same place: at most its size changed, and a
		// new size is the picture's own news (the session's resize path).
		v.W, v.H = r.w, r.h
		return
	}
	v.Epoch++
	v.Shown, v.Main = id, main
	v.X, v.Y, v.W, v.H = r.x, r.y, r.w, r.h
	if !first {
		v.Lost = lost
	}
}
