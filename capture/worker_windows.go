// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package capture

import (
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// backend is one capture path. All of its methods run on the worker's thread.
type backend interface {
	name() string
	// next: a new picture, or nil, nil when nothing changed in time. An error
	// means the path is broken beyond its own repair.
	next(timeout time.Duration, st *Stats) (*media.BGRA, error)
	close()
}

// winCapturer runs one backend on one OS thread that it never leaves: the
// thread's desktop assignment, the D3D device and the GDI handles all belong
// to that thread. Callers may come from any goroutine.
type winCapturer struct {
	calls chan func()
	mode  string // auto, dxgi, gdi

	// worker thread only
	desk      follower
	be        backend
	brokenAt  time.Time // auto: since when dxgi has been failing
	lastRetry time.Time // auto: when dxgi was last tried from gdi

	st Stats // the worker's own copy; backends write into it

	mu     sync.Mutex
	pub    Stats // what Stats() hands out: st as it was after the last call
	closed bool
}

const (
	dxgiGiveUpAfter = 5 * time.Second
	dxgiRetryEvery  = 10 * time.Second
)

func open(mode string) (Capturer, error) {
	c := &winCapturer{calls: make(chan func()), mode: mode}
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
		procSetProcessDPIAware.Call() // real pixels from GetSystemMetrics; failure is harmless
		if _, e := c.desk.follow(true); e != nil {
			c.st.LastError = e.Error() // stay on the thread's own desktop
		}
		c.st.Desktop = c.desk.name
		if mode != "gdi" {
			var d *dxgi
			if d, err = openDXGI(&c.desk, &c.st); err == nil {
				c.be = d
			} else if mode == "auto" {
				c.st.LastError = "dxgi: " + err.Error()
				c.st.Fallbacks++
				err = nil
			}
		}
		if c.be == nil && err == nil {
			var g *gdi
			if g, err = openGDI(&c.desk, &c.st); err == nil {
				c.be = g
				c.lastRetry = time.Now()
			}
		}
		if c.be != nil {
			c.st.Path = c.be.name()
		}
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
		if c.mode == "auto" {
			c.maybeReturnToDXGI()
		}
		pic, err = c.be.next(timeout, &c.st)
		if err != nil && c.mode == "auto" && c.be.name() == "dxgi" {
			// Desktop Duplication is broken beyond its own retries. Give it
			// dxgiGiveUpAfter in all before leaving it: a desktop switch can
			// take a moment, and leaving for gdi costs frame rate.
			if c.brokenAt.IsZero() {
				c.brokenAt = time.Now()
			}
			c.st.LastError = "dxgi: " + err.Error()
			if time.Since(c.brokenAt) < dxgiGiveUpAfter {
				err = nil
				return
			}
			c.be.close()
			c.be = nil
			g, gerr := openGDI(&c.desk, &c.st)
			if gerr != nil {
				err = gerr
				return
			}
			c.be, c.brokenAt, c.lastRetry = g, time.Time{}, time.Now()
			c.st.Fallbacks++
			c.st.Path = "gdi"
			err = nil
			return
		}
		if err == nil {
			c.brokenAt = time.Time{}
		}
		if pic != nil {
			c.st.Frames++
			c.st.W, c.st.H = pic.W, pic.H
		} else if err == nil {
			c.st.Timeouts++
		}
		c.st.Desktop = c.desk.name
	})
	return pic, err
}

// maybeReturnToDXGI: on the gdi path of "auto", try Desktop Duplication again
// now and then (one attempt, no waiting).
func (c *winCapturer) maybeReturnToDXGI() {
	if c.be.name() != "gdi" || time.Since(c.lastRetry) < dxgiRetryEvery {
		return
	}
	c.lastRetry = time.Now()
	d, err := openDXGI(&c.desk, &c.st)
	if err != nil {
		return
	}
	c.be.close()
	c.be = d
	c.st.Returns++
	c.st.Path = "dxgi"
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
