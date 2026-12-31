// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"bytes"
	"errors"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/awake"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// backend is one capture path. All of its methods run on the worker's thread.
type backend interface {
	name() string
	// next: a new picture, or nil, nil when nothing changed in time. An error
	// means the path is broken beyond its own repair.
	next(timeout time.Duration, st *Stats) (*media.BGRA, error)
	close()
	// shows: Windows' name of the screen in the picture ("" = the main one,
	// not named) and its rectangle on the desktop.
	shows() (string, rect)
	// retarget: build again on another screen ("" = the main one).
	retarget(name string, r rect, st *Stats) error
}

// paths decides which capture path the pictures come from: it opens them, judges what they give and goes
// from one to the other. It names no Windows call, so the tests run it with paths of their own. Used from
// the capture's one thread.
type paths struct {
	mode     string // auto, dxgi, gdi
	openDXGI func(name string) (backend, error)
	openGDI  func(name string, r rect) (backend, error)
	desktop  func() string      // the name of the input desktop the thread is attached to
	display  func() awake.State // what Windows says of the display

	be        backend
	brokenAt  time.Time     // auto: since when dxgi has been failing
	lastRetry time.Time     // auto: when dxgi was last tried from gdi
	retry     time.Duration // auto: the pause between two such tries
	on        world         // auto, on gdi: as it was at the last look

	black      blackWatch // of the dxgi path as it is built now
	blackBuild uint64     // the count of rebuilds it is of

	st  Stats       // the worker's own copy; backends write into it
	scr screenState // which screen is shown (screenstate.go)
}

// world: what can end the reason why dxgi gave nothing but black.
type world struct {
	desktop string
	display awake.State
}

const (
	dxgiGiveUpAfter = 5 * time.Second
	// lastAsk: how long dxgi is given for a picture before it is left for gdi's: several pictures of a
	// 60 Hz screen, and seen by nobody.
	lastAsk = 50 * time.Millisecond
)

// keptTarget: the screen a duplication that was just built goes on asking for. Another screen than the one asked
// for was built: that one is gone and the session gives the wish up (screenState.builtAs), so its name is
// forgotten here too. Kept, the next rebuild, the one of the screen's own return, would put it back into the
// picture without anybody asking (seen on Windows: a display switched off and on again).
func keptTarget(target, built string) string {
	if built != target {
		return ""
	}
	return target
}

// open: the first path.
func (c *paths) open() (err error) {
	if c.mode != "gdi" {
		var d backend
		if d, err = c.openDXGI(""); err == nil {
			c.be = d
		} else if c.mode == "auto" {
			c.st.LastError = "dxgi: " + err.Error()
			c.st.Fallbacks++
			err = nil
		}
	}
	if c.be == nil && err == nil {
		var g backend
		if g, err = c.openGDI("", rect{}); err == nil {
			c.onGDI(g, time.Now())
		}
	}
	if c.be != nil {
		c.st.Path = c.be.name()
		c.scr.builtAs(c.be.shows())
	}
	return err
}

// onGDI: from here on the pictures come from gdi.
func (c *paths) onGDI(g backend, now time.Time) {
	c.be, c.lastRetry, c.st.Path = g, now, "gdi"
	c.on = world{c.desktop(), c.display()}
}

// next: a new picture, or nil when there is none in time. screens is done before the picture is asked for:
// it may build the path again on another screen.
func (c *paths) next(timeout time.Duration, screens func()) (pic *media.BGRA, err error) {
	if c.mode == "auto" {
		c.maybeReturnToDXGI()
	}
	screens()
	pic, err = c.be.next(timeout, &c.st)
	if err != nil && c.mode == "auto" && c.be.name() == "dxgi" {
		// Desktop Duplication is broken beyond its own retries. Give it
		// dxgiGiveUpAfter in all before leaving it: a desktop switch can
		// take a moment, and leaving for gdi costs frame rate.
		if c.brokenAt.IsZero() {
			c.brokenAt = time.Now()
		}
		c.st.LastError = "dxgi: " + err.Error()
		if errors.Is(err, ErrEnding) {
			return nil, err // no other path either
		}
		if time.Since(c.brokenAt) < dxgiGiveUpAfter {
			return nil, nil
		}
		c.be.close()
		c.be = nil
		name, r := c.scr.target()
		g, err := c.openGDI(name, r)
		if err != nil {
			return nil, err
		}
		c.onGDI(g, time.Now())
		c.brokenAt = time.Time{}
		c.st.Fallbacks++
		return nil, nil
	}
	if err == nil && c.mode == "auto" && c.be.name() == "dxgi" {
		pic = c.notOnlyBlack(pic)
	}
	if err == nil {
		c.brokenAt = time.Time{}
	}
	if pic != nil {
		// The backend may have built itself again inside next (a desktop
		// switch, a mode change): what it shows now is said before the
		// picture is counted, so the view's change comes with this picture.
		if n, r := c.be.shows(); n != c.scr.built || r != c.scr.builtRect {
			c.scr.builtAs(n, r)
		}
		c.scr.picture()
		c.st.Frames++
		c.st.W, c.st.H = pic.W, pic.H
	} else if err == nil {
		c.st.Timeouts++
	}
	c.st.Desktop = c.desktop()
	return pic, err
}

// maybeReturnToDXGI: on the gdi path of "auto", try Desktop Duplication again
// now and then (one attempt, no waiting), and at once when the display came on
// or another desktop has the input.
func (c *paths) maybeReturnToDXGI() {
	if c.be.name() != "gdi" {
		return
	}
	was := c.on
	c.on = world{c.desktop(), c.display()}
	if c.on.desktop != was.desktop || was.display == awake.Off && c.on.display != awake.Off {
		c.retry = dxgiRetryEvery
	} else if time.Since(c.lastRetry) < c.retry {
		return
	}
	c.lastRetry = time.Now()
	name, _ := c.scr.target()
	d, err := c.openDXGI(name)
	if err != nil {
		return
	}
	c.be.close()
	c.be = d
	c.scr.builtAs(d.shows())
	c.black = blackWatch{}
	c.st.Returns++
	c.st.Path = "dxgi"
}

// notOnlyBlack: what is handed out of what Desktop Duplication gave (nil: nothing new); see blackwatch.go.
// When GDI has a picture where it gives only black, the capture goes on with GDI ("auto" only).
func (c *paths) notOnlyBlack(pic *media.BGRA) *media.BGRA {
	if c.st.Reinits != c.blackBuild {
		c.black, c.blackBuild = blackWatch{}, c.st.Reinits
	}
	now, act := time.Now(), blackPass
	if pic == nil {
		act = c.black.nothing(now)
	} else {
		black := allBlack(pic)
		if act = c.black.picture(now, black); !black {
			c.retry = dxgiRetryEvery
		}
	}
	switch act {
	case blackPass:
		return pic
	case blackHold:
		if pic != nil {
			c.st.BlackHeld++
		}
		return nil
	}
	var seen *media.BGRA
	name, r := c.scr.target()
	g, err := c.openGDI(name, r)
	if err == nil {
		seen, err = g.next(0, &c.st)
	}
	if err != nil {
		c.st.LastError = "gdi, asked about a black picture: " + err.Error()
	}
	if seen != nil && !allBlack(seen) {
		// The screen may have stopped being black between the two looks (a dark scene that ends): dxgi is
		// asked once more before it is left. What it gave before goes back to Windows with that.
		built := c.st.Reinits
		again, err := c.be.next(lastAsk, &c.st)
		if err == nil && again != nil && !allBlack(again) {
			c.black, c.blackBuild = blackWatch{shown: true}, c.st.Reinits
			c.retry = dxgiRetryEvery
			g.close()
			return again
		}
		if c.st.Reinits != built {
			// It built itself again, or tried to (another desktop, another size): a new build is judged
			// anew, and gdi's picture may be of the desktop before.
			g.close()
			return nil
		}
		c.be.close()
		c.onGDI(g, now)
		c.retry = retryAfterBlack(c.retry)
		c.st.Fallbacks++
		c.st.LastError = "dxgi: only black or nothing, and gdi has a picture"
		return seen
	}
	if seen == nil && pic == nil && !c.black.shown {
		c.black.since = now // GDI said nothing and the viewer has nothing: ask again soon
	} else if c.black.isAgreed(now) && pic == nil {
		// What was held has gone back to Windows, if anything came: GDI's own black picture, copied
		// because its memory goes with it.
		p := *seen
		p.Pix = bytes.Clone(seen.Pix)
		pic = &p
	}
	if g != nil {
		g.close()
	}
	return pic
}
