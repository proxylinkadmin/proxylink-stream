// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/awake"
	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// winCapturer runs one backend on one OS thread that it never leaves: the
// thread's desktop assignment, the D3D device and the GDI handles all belong
// to that thread. Callers may come from any goroutine.
type winCapturer struct {
	calls chan func()

	// worker thread only
	desk follower
	paths

	// When the screens were last looked at, and what Windows counted then.
	lastPoll   time.Time
	metrics    [5]int32
	listFailed bool // the last listing failed: it is tried again at every look

	mu      sync.Mutex
	pub     Stats // what Stats() hands out: st as it was after the last call
	pubView View  // what Screen() hands out
	wishID  uint8 // the newest Want, taken by the worker in its next call
	wishSeq uint32
	closed  bool
}

func open(mode string) (Capturer, error) {
	c := &winCapturer{calls: make(chan func()), desk: follower{at: &doing.Mark{}}}
	c.paths = paths{
		mode:  mode,
		retry: dxgiRetryEvery,
		openDXGI: func(name string) (backend, error) {
			d, err := openDXGI(&c.desk, &c.st, name)
			if err != nil {
				return nil, err // never a typed nil in the interface
			}
			return d, nil
		},
		openGDI: func(name string, r rect) (backend, error) {
			g, err := openGDI(&c.desk, &c.st, name, r)
			if err != nil {
				return nil, err
			}
			return g, nil
		},
		desktop: func() string { return c.desk.name },
		display: awake.CurrentState,
	}
	newest.Store(c.desk.at)
	go func() {
		// Locked for life and never unlocked: when this goroutine ends the Go
		// runtime ends the thread, which is what a thread with a changed
		// desktop should do.
		runtime.LockOSThread()
		for f := range c.calls {
			f()
		}
	}()
	var err error
	c.do(func() {
		c.desk.at.Set("SetProcessDPIAware")
		procSetProcessDPIAware.Call() // real pixels from GetSystemMetrics; failure is harmless
		if _, e := c.desk.follow(true); e != nil {
			c.st.LastError = e.Error() // stay on the thread's own desktop
		}
		c.st.Desktop = c.desk.name
		c.listScreens()
		err = c.open()
	})
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *winCapturer) do(f func()) {
	done := make(chan struct{})
	c.calls <- func() {
		defer close(done)
		f()
		c.mu.Lock()
		c.pub = c.st
		c.pubView = c.scr.view
		c.mu.Unlock()
	}
	<-done
}

func (c *winCapturer) Name() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pub.Path
}

// Stats never waits for a running Next: it returns the counters as they
// stood when the last call on the worker thread ended.
func (c *winCapturer) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pub
}

// Doing: the Windows call the capture thread is in (package doing). No lock, never waits.
func (c *winCapturer) Doing() (string, time.Time) { return c.desk.at.Get() }

var errClosed = errors.New("capture: closed")

func (c *winCapturer) Next(timeout time.Duration) (pic *media.BGRA, err error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	c.do(func() {
		if c.be == nil {
			err = errClosed
			return
		}
		if c.desk.ending.Load() {
			err = ErrEnding
			return
		}
		pic, err = c.paths.next(timeout, c.screenStep)
	})
	return pic, err
}

// Ending (Ender): no lock and no wait; the worker looks at it before every Next and every try to open.
func (c *winCapturer) Ending() { c.desk.ending.Store(true) }

// Screen: the PC's screens and which one is in the picture, as they stood
// after the last call on the worker thread (never waits for a running Next).
func (c *winCapturer) Screen() View {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pubView
}

// Want: show the screen with this id (0 = the main one). seq names the wish;
// the view's Served says when it was answered. May be called from any
// goroutine; the worker acts on it in its next call.
func (c *winCapturer) Want(id uint8, seq uint32) {
	c.mu.Lock()
	c.wishID, c.wishSeq = id, seq
	c.mu.Unlock()
}

// screenPollEvery: how often the worker asks Windows whether its screens changed.
const screenPollEvery = time.Second

// listScreens (worker thread): list the screens now. When the listing fails
// the numbers it was made under are NOT kept, so the next look (a second
// later) sees them as changed and lists again.
func (c *winCapturer) listScreens() {
	c.lastPoll = time.Now()
	c.desk.at.Set("GetSystemMetrics")
	m := screenMetrics()
	found, err := enumOutputs(c.desk.at)
	if err != nil {
		c.st.LastError = "screens: " + err.Error()
		c.listFailed = true
		c.scr.enumerated(nil, false, m)
		return
	}
	c.metrics, c.listFailed = m, false
	c.scr.enumerated(found, true, m)
}

// screenStep (worker thread, before a picture is asked for): take a new wish,
// look whether Windows' screens changed, and build the backend again when
// another screen must be shown.
func (c *winCapturer) screenStep() {
	c.mu.Lock()
	id, seq := c.wishID, c.wishSeq
	c.mu.Unlock()
	c.scr.wish(id, seq)
	if time.Since(c.lastPoll) >= screenPollEvery {
		c.lastPoll = time.Now()
		if m := screenMetrics(); m != c.metrics || !c.scr.have || c.listFailed {
			c.listScreens()
		}
	}
	if !c.scr.stale() {
		return
	}
	name, r := c.scr.target()
	err := c.be.retarget(name, r, &c.st)
	if err != nil && name != "" {
		c.scr.failed()
		err = c.be.retarget("", rect{}, &c.st)
	}
	if err == nil {
		c.scr.builtAs(c.be.shows())
	}
}

func (c *winCapturer) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.do(func() {
		if c.be != nil {
			c.be.close()
			c.be = nil
		}
		c.desk.close()
	})
	close(c.calls)
	return nil
}
