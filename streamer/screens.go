// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/screens"
)

// ScreenSource is a FrameSource of a PC with screens to choose from
// (screen.Source). Screen is read after Next and names the screen the picture
// just handed out is of; Want asks for another one (0 = the main screen).
// A source starts on the main screen, and a session makes its own source: a
// screen chosen in one session is never the next session's.
type ScreenSource interface {
	Screen() screens.View
	Want(id uint8, seq uint32)
}

// MaxUnaskedPerMinute: changes of the shown screen that nobody asked for (the
// shown monitor unplugged, the main screen moved) beyond this in a minute
// make the session wait for the screens to calm down (FlapSettle), on the main
// screen. It never ends the session: a loose cable or a dock is not the
// person's doing and not a broken PC.
const MaxUnaskedPerMinute = 6

// FlapSettle: how long the screens must stay as they are, once over
// MaxUnaskedPerMinute, before a picture is encoded again.
const FlapSettle = 2 * time.Second

// screenMsg: the capture loop's word to the input loop about the screens.
type screenMsg struct {
	v     screens.View
	w, h  int // the picture's size (hand)
	fw    int // and the size of the screen it shows: the same unless the picture was made smaller
	fh    int
	ts    uint32 // RTP timestamp of the first frame of v.Shown
	why   uint8  // screens.Why..
	hand  bool   // the picture is of another screen, or of another place, from its next frame on
	first bool   // the session's first list
	done  chan struct{}
}

// screenOf: a view as the applier takes it.
func screenOf(v screens.View) input.Screen {
	return input.Screen{Out: input.Rect{Left: v.X, Top: v.Y, W: v.W, H: v.H}, Main: v.Main, Monitors: v.Monitors,
		Virt: input.Rect{Left: v.VX, Top: v.VY, W: v.VW, H: v.VH}}
}

// listed: this view can be said to the page (a list, and a shown screen in it).
func listed(v screens.View) bool { return v.OK && v.Epoch != 0 && v.Shown != 0 }

// screenText: the view as the input state's word, "" when it cannot be said
// (the list does not pass its own check, or the shown screen is smaller than
// the picture said to be of it).
func screenText(v screens.View, ts uint32, why uint8, picW, picH int) string {
	if !listed(v) {
		return ""
	}
	l := screens.List{Shown: v.Shown, Why: why, FirstTS: ts, Outputs: v.List}
	if screens.Check(l) != nil || !l.Fits(picW, picH) {
		return ""
	}
	return screens.Text(l)
}

// whyOf: why the capture's view moved from old to v.
func whyOf(old, v screens.View) uint8 {
	switch {
	case v.Lost && (v.Served != old.Served || v.Epoch != old.Epoch):
		return screens.WhyLost
	case v.Served != old.Served:
		return screens.WhyAsked
	}
	return screens.WhyChanged
}

// wish: ask the capture for the screen with this id (0 = the main one). The
// input loop asks for the technician, and the session for itself (own: the
// calm, a change given up), which is remembered by the wish's own sequence
// number so that the answer to exactly that wish is said as nobody's choice.
func (x *sess) wish(id uint8, own bool) {
	for {
		old := x.wantOut.Load()
		seq := old>>8 + 1
		if x.wantOut.CompareAndSwap(old, seq<<8|uint64(id)) {
			if own {
				x.ownWish.Store(uint32(seq))
			}
			return
		}
	}
}

// handScreen: the picture in the capture loop's hand is the first of another
// screen (or of the same one at another place). The input loop takes the new
// rectangle and moves the generation BEFORE this returns, so nothing of that
// screen is encoded while a click could still be mapped with the old one.
// false: the session is ending.
func (x *sess) handScreen(m screenMsg) bool {
	m.hand, m.done = true, make(chan struct{})
	select {
	case x.screenCh <- m:
	case <-x.ctx.Done():
		return false
	}
	select {
	case <-m.done:
		return true
	case <-x.ctx.Done():
		return false
	}
}

// tellScreens: the list changed and the picture is of the same screen at the
// same place (or: the session's first list). Never waits; the newest wins.
func (x *sess) tellScreens(m screenMsg) {
	for {
		select {
		case x.listCh <- m:
			return
		default:
		}
		select {
		case <-x.listCh:
		default:
		}
	}
}

// askScreen (input loop): the technician asked for the screen with this id.
// Applied = the capture was asked (or it is the one shown already: nothing
// moves); NoOutput = not in the PC's list now, or it cannot be shown; Busy =
// the screens are calming down after flapping.
func (x *sess) askScreen(app *input.Applier, v screens.View, id uint8, now time.Time) input.Result {
	if x.calm.Load() {
		return input.Busy
	}
	var o screens.Output
	found := false
	if listed(v) {
		for _, c := range v.List {
			if c.ID == id {
				o, found = c, true
			}
		}
	}
	if !found || o.Cannot {
		return input.NoOutput
	}
	if o.ID == v.Shown {
		return input.Applied
	}
	app.BeginSwitch(now)
	x.wish(id, false)
	x.count(func(s *Stats) { s.ScreenAsks++ })
	return input.Applied
}

// unasked: when the shown screen changed without anybody asking (the last minute's only).
type unasked struct{ at []time.Time }

func (u *unasked) add(now time.Time) int {
	cut := now.Add(-time.Minute)
	i := 0
	for i < len(u.at) && !u.at[i].After(cut) {
		i++
	}
	u.at = append(u.at[i:], now)
	return len(u.at)
}

// screenStep (capture loop, with the picture f in hand, before anything of it
// is encoded): follow the capture's view. It returns the view to keep, whether
// an encoder must be made for f before it is encoded, and false when the
// session is ending.
func (x *sess) screenStep(ss ScreenSource, old screens.View, f *media.Frame, ts uint32, started bool, fl *unasked, calmUntil *time.Time) (v screens.View, remake, ok bool) {
	v = ss.Screen()
	now := time.Now()
	switch {
	case v.Epoch != old.Epoch || v.Served != old.Served:
		why := whyOf(old, v)
		if own := x.ownWish.Load(); why == screens.WhyAsked && (v.Served == own && own != 0 || x.calm.Load()) {
			why = screens.WhyLost // the wish was the session's own (back to the main screen), nobody's choice
		}
		fw, fh := f.Full()
		if !x.handScreen(screenMsg{v: v, w: f.W, h: f.H, fw: fw, fh: fh, ts: ts, why: why}) {
			return v, false, false
		}
		x.count(func(s *Stats) {
			switch why {
			case screens.WhyAsked:
				s.ScreenSwitches++
			case screens.WhyLost:
				s.ScreenLost++
			default:
				s.ScreenMoved++
			}
		})
		x.a.logf("session %x: the picture is of screen %d of %d now (%s), %dx%d", x.start.Session[:4], v.Shown, len(v.List), whyWord(why), f.W, f.H)
		if why != screens.WhyAsked && v.Epoch != old.Epoch {
			if n := fl.add(now); n > MaxUnaskedPerMinute {
				// The screens flap: back to the main one, and no picture until they hold still.
				*calmUntil = now.Add(FlapSettle)
				if !x.calm.Swap(true) {
					x.count(func(s *Stats) { s.ScreenCalms++ })
					x.a.logf("session %x: the shown screen changed %d times in a minute without being asked: waiting for the screens to hold still, on the main screen", x.start.Session[:4], n)
					if !v.Main { // with the main screen in the picture already there is nothing to wish for
						x.wish(0, true)
					}
				}
			}
		}
		return v, true, true
	case v.ListSeq != old.ListSeq || !started:
		x.tellScreens(screenMsg{v: v, w: f.W, h: f.H, ts: ts, why: screens.WhyChanged, first: !started})
	}
	return v, false, true
}

func whyWord(w uint8) string {
	switch w {
	case screens.WhyAsked:
		return "asked"
	case screens.WhyLost:
		return "the screen shown went away or the one asked for could not be shown"
	case screens.WhyStart:
		return "start"
	}
	return "its place changed"
}

// listIsOld: a list message that is not of the view the input loop holds. The
// capture loop says a list change and a change of screen from two different
// frames and on two channels; when the input loop was busy for longer than a
// frame, it may take the hand-over first and the older list after it. Taken,
// that list would put the OLD screen's rectangle and "shown" under the NEW
// generation. It is dropped: the hand-over carried a newer list.
func listIsOld(held, m screens.View) bool {
	return m.Epoch != held.Epoch || m.Served != held.Served || int32(m.ListSeq-held.ListSeq) < 0
}

// giveUpSwitch (input loop, once a second): an asked change of screen whose
// first picture never came is given up, and the capture is asked for the main
// screen so that it says which screen the picture is of (a hand-over, with a
// new generation, as lost). A switch always ends.
func (x *sess) giveUpSwitch(app *input.Applier, now time.Time) bool {
	if !app.SwitchOverdue(now) {
		return false
	}
	app.GiveUpSwitch(now)
	x.wish(0, true)
	x.count(func(s *Stats) { s.ScreenGaveUp++ })
	x.a.logf("session %x: the screen asked for showed no picture in %v: given up, the main screen is asked for", x.start.Session[:4], input.SwitchWait)
	return true
}
