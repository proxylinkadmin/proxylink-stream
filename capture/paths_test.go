// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"errors"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/awake"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// path is a capture path of the test's own.
type path struct {
	is     string
	gives  func(st *Stats) (*media.BGRA, error) // nil: nothing new
	closed bool
}

func (p *path) name() string { return p.is }
func (p *path) next(_ time.Duration, st *Stats) (*media.BGRA, error) {
	if p.gives == nil {
		return nil, nil
	}
	return p.gives(st)
}
func (p *path) close()                              { p.closed = true }
func (p *path) shows() (string, rect)               { return "", rect{} }
func (p *path) retarget(string, rect, *Stats) error { return nil }

func shade(b byte) *media.BGRA {
	p := &media.BGRA{W: 2, H: 2, Stride: 8, Pix: make([]byte, 16)}
	p.Pix[0] = b
	return p
}

func always(p *media.BGRA) func(*Stats) (*media.BGRA, error) {
	return func(*Stats) (*media.BGRA, error) { return p, nil }
}

// pc is a PC whose dxgi and gdi give what the test says; every open makes a new path of it.
type pc struct {
	paths
	dx, gd  func(*Stats) (*media.BGRA, error)
	dxs     []*path
	gds     []*path
	desk    string
	screen  awake.State
	screens int // how often the screens were looked at
}

func newPC(t *testing.T, mode string, dx, gd func(*Stats) (*media.BGRA, error)) *pc {
	t.Helper()
	p := &pc{dx: dx, gd: gd, desk: "Default", screen: awake.On}
	p.paths = paths{mode: mode, retry: dxgiRetryEvery,
		openDXGI: func(string) (backend, error) {
			p.dxs = append(p.dxs, &path{is: "dxgi", gives: func(st *Stats) (*media.BGRA, error) { return p.dx(st) }})
			return p.dxs[len(p.dxs)-1], nil
		},
		openGDI: func(string, rect) (backend, error) {
			p.gds = append(p.gds, &path{is: "gdi", gives: func(st *Stats) (*media.BGRA, error) { return p.gd(st) }})
			return p.gds[len(p.gds)-1], nil
		},
		desktop: func() string { return p.desk },
		display: func() awake.State { return p.screen },
	}
	if err := p.open(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *pc) take(t *testing.T) *media.BGRA {
	t.Helper()
	pic, err := p.next(0, func() { p.screens++ })
	if err != nil {
		t.Fatal(err)
	}
	return pic
}

// late: the black came longer ago than GDI is waited with.
func (p *pc) late() {
	if !p.black.since.IsZero() {
		p.black.since = p.black.since.Add(-blackWait)
	}
}

// The display is off: dxgi has black, or nothing at all, and gdi has the picture. The black one is never
// handed out, gdi's is, and the capture goes on with gdi.
func TestABlackPictureIsNotHandedOutAndGDITakesOver(t *testing.T) {
	real := shade(200)
	for name, dx := range map[string]func(*Stats) (*media.BGRA, error){"black": always(shade(0)), "nothing": always(nil)} {
		p := newPC(t, "auto", dx, always(real))
		if pic := p.take(t); pic != nil {
			t.Fatalf("%s: handed out at once", name)
		}
		if held := p.st.BlackHeld; held != map[string]uint64{"black": 1, "nothing": 0}[name] {
			t.Fatalf("%s: %d held back", name, held)
		}
		p.late()
		if pic := p.take(t); pic != real || p.st.Path != "gdi" || p.st.Fallbacks != 1 || p.st.Frames != 1 {
			t.Fatalf("%s: %+v, %+v", name, pic, p.st)
		}
		if !p.dxs[0].closed || p.gds[0].closed || p.take(t) != real {
			t.Fatalf("%s: gdi is not what is captured with now", name)
		}
		if p.screens != 3 {
			t.Fatalf("%s: the screens were looked at %d times", name, p.screens)
		}
	}
}

// The screen is really black: gdi says so, the picture is owed and handed out, and dxgi stays.
func TestAReallyBlackScreenIsHandedOut(t *testing.T) {
	for name, dx := range map[string]func(*Stats) (*media.BGRA, error){"black": always(shade(0)), "nothing": always(nil)} {
		p := newPC(t, "auto", dx, always(shade(0)))
		p.take(t)
		p.late()
		if pic := p.take(t); pic == nil || !allBlack(pic) || p.st.Path != "dxgi" || !p.gds[0].closed || p.dxs[0].closed {
			t.Fatalf("%s: %+v, %+v", name, pic, p.st)
		}
	}
}

// Only "auto" has another path: what a chosen one gives is handed out as it is.
func TestAChosenPathIsNotLeft(t *testing.T) {
	black := shade(0)
	p := newPC(t, "dxgi", always(black), always(shade(200)))
	if p.take(t) != black || len(p.gds) != 0 {
		t.Fatal("dxgi was chosen")
	}
}

// The screen stopped being black while gdi was asked: dxgi is not left.
func TestDXGIIsAskedOnceMoreBeforeItIsLeft(t *testing.T) {
	bright := shade(90)
	p := newPC(t, "auto", always(shade(0)), nil)
	p.gd = func(*Stats) (*media.BGRA, error) { p.dx = always(bright); return shade(200), nil }
	p.take(t)
	p.late()
	if pic := p.take(t); pic != bright || p.st.Path != "dxgi" || p.st.Fallbacks != 0 || !p.gds[0].closed {
		t.Fatalf("%+v, %+v", pic, p.st)
	}
	p.dx = always(nil) // a still screen from here on
	p.take(t)
	p.late()
	if p.take(t); len(p.gds) != 1 {
		t.Fatal("a still screen was taken for a missing picture")
	}

	// It built itself again while it was asked (another desktop): gdi's picture may be of the one before.
	p = newPC(t, "auto", always(shade(0)), nil)
	p.gd = func(*Stats) (*media.BGRA, error) {
		p.dx = func(st *Stats) (*media.BGRA, error) { st.Reinits++; p.desk = "Winlogon"; return nil, nil }
		return shade(200), nil
	}
	p.take(t)
	p.late()
	if pic := p.take(t); pic != nil || p.st.Path != "dxgi" || !p.gds[0].closed {
		t.Fatalf("%+v, %+v", pic, p.st)
	}
}

// From gdi, dxgi is tried again when its time has come, and at once when the display comes on or another
// desktop has the input.
func TestTheWayBackToDXGI(t *testing.T) {
	for name, c := range map[string]struct {
		change func(p *pc)
		back   bool
	}{
		"nothing changed":     {func(*pc) {}, false},
		"the display is off":  {func(p *pc) { p.screen = awake.Off }, false},
		"the display came on": {func(p *pc) { p.on.display = awake.Off }, true},
		"another desktop":     {func(p *pc) { p.desk = "Winlogon" }, true},
		"its time has come":   {func(p *pc) { p.lastRetry = p.lastRetry.Add(-dxgiRetryMax) }, true},
	} {
		p := newPC(t, "auto", always(nil), always(shade(200)))
		p.take(t)
		p.late()
		p.take(t)
		if p.st.Path != "gdi" {
			t.Fatal(p.st)
		}
		p.retry = dxgiRetryMax // black again and again
		p.dx = always(shade(90))
		c.change(p)
		p.take(t)
		if back := p.st.Path == "dxgi"; back != c.back || back != (p.st.Returns == 1) || p.gds[0].closed != back {
			t.Errorf("%s: %+v", name, p.st)
		}
		if c.back && p.retry != dxgiRetryEvery {
			t.Errorf("%s: the next pause is %s", name, p.retry)
		}
	}
}

// No Desktop Duplication at the start, and one that breaks later: gdi, after dxgiGiveUpAfter.
func TestABrokenDXGI(t *testing.T) {
	p := newPC(t, "auto", always(shade(90)), always(shade(200)))
	p.dx = func(*Stats) (*media.BGRA, error) { return nil, errors.New("device removed") }
	if p.take(t); p.st.Path != "dxgi" {
		t.Fatal("left at the first error")
	}
	p.brokenAt = p.brokenAt.Add(-dxgiGiveUpAfter)
	if p.take(t); p.st.Path != "gdi" || p.st.LastError != "dxgi: device removed" || p.take(t) == nil {
		t.Fatalf("%+v", p.st)
	}
	p = &pc{}
	p.paths = paths{mode: "auto", openDXGI: func(string) (backend, error) { return nil, errors.New("no adapter") },
		openGDI: func(string, rect) (backend, error) { return &path{is: "gdi"}, nil },
		desktop: func() string { return "" }, display: func() awake.State { return awake.Unknown }}
	if err := p.open(); err != nil || p.st.Path != "gdi" || p.st.Fallbacks != 1 {
		t.Fatalf("%v, %+v", err, p.st)
	}
}
