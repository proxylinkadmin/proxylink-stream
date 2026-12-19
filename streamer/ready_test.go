// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// Device signals (packages pcready, pcstatus): what the worker's keep-alive carries on the PC's own
// control connection. The stand-in server reads the raw frames; what the product's ingest does with
// them is tested on the server's side.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// alive: the next keep-alive's payload (skipping every other frame).
func (r *prig) alive(within time.Duration) []byte {
	r.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		r.srv.SetDeadAfter(time.Until(deadline))
		typ, p, err := r.srv.Read()
		if err != nil {
			r.t.Fatalf("no keep-alive within %s: %v", within, err)
		}
		if typ == pcctl.TypeAlive {
			return p
		}
	}
	r.t.Fatalf("no keep-alive within %s", within)
	return nil
}

// aliveWord: keep-alives until one carries want.
func (r *prig) aliveWord(want pcstatus.Word, within time.Duration) {
	r.t.Helper()
	deadline := time.Now().Add(within)
	var last []byte
	for time.Now().Before(deadline) {
		last = r.alive(time.Until(deadline))
		if w, ok := pcstatus.Parse(last); ok && w == want {
			return
		}
	}
	r.t.Fatalf("no keep-alive said %+v within %s (last % x)", want, within, last)
}

type okChecks struct{ svcErr, conErr, encErr error }

func (c *okChecks) tracker() *pcready.Tracker {
	return pcready.New(pcready.Checks{
		Service: func() (uint8, uint16, uint8, error) { return 0, 60, 0, c.svcErr },
		Console: func() error { return c.conErr },
		Encoder: func() error { return c.encErr },
	})
}

// The first keep-alive of a connection goes out at once (not after IdleAlive) and carries the word.
func TestProductFirstKeepAliveSaysReadyAtOnce(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r := newPrigWith(t, func(c *streamer.Config) { c.Ready = tr })
	p := r.alive(3 * time.Second)
	w, ok := pcstatus.Parse(p)
	if !ok || w != (pcstatus.Word{Ready: true, QuickEnds: 0, Healthy: 60}) {
		t.Fatalf("the first keep-alive carried % x (%+v)", p, w)
	}
}

// A tracker that knows nothing yet says exactly the unknown word: not ready, 255 quick ends.
func TestProductKeepAliveOfATrackerThatKnowsNothing(t *testing.T) {
	tr := (&okChecks{}).tracker() // never refreshed
	r := newPrigWith(t, func(c *streamer.Config) { c.Ready = tr })
	p := r.alive(3 * time.Second)
	if w, ok := pcstatus.Parse(p); !ok || w.Ready || w.QuickEnds != pcready.UnknownQuick {
		t.Fatalf("% x", p)
	}
}

// No tracker (and every install that is not the product's): the keep-alive is empty, as before.
func TestKeepAliveWithoutATrackerIsEmpty(t *testing.T) {
	r := newPrig(t)
	if p := r.alive(pcctl.IdleAlive + 3*time.Second); len(p) != 0 {
		t.Fatalf("a keep-alive with no tracker carried % x", p)
	}
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r2 := newPrigWith(t, func(c *streamer.Config) { c.Ready, c.Product = tr, nil })
	if p := r2.alive(pcctl.IdleAlive + 3*time.Second); len(p) != 0 {
		t.Fatalf("a keep-alive outside the product carried % x", p)
	}
}

// A check that fails takes `ready` back in the very next keep-alive, not after IdleAlive.
func TestProductReadyTakenBackIsSaidAtOnce(t *testing.T) {
	c := &okChecks{}
	tr := c.tracker()
	tr.Refresh()
	r := newPrigWith(t, func(cfg *streamer.Config) { cfg.Ready = tr })
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	c.conErr = errors.New("another session has the console")
	t0 := time.Now()
	tr.Refresh()
	r.aliveWord(pcstatus.Word{Ready: false, Healthy: 60}, 3*time.Second)
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("not ready was said after %s", d)
	}
	// and `ready` again is NOT said at once: the connection's pacer holds it (ingest ends a
	// connection that changes its word too often)
	c.conErr = nil
	tr.Refresh()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		r.srv.SetDeadAfter(2 * time.Second)
		typ, p, err := r.srv.Read()
		if err != nil {
			break
		}
		if w, ok := pcstatus.Parse(p); typ == pcctl.TypeAlive && ok && w.Ready {
			t.Fatal("ready was said again within the gap")
		}
	}
}

// A session whose capture fails takes `ready` back; nothing is said ready after it until the
// encoder check passed again.
func TestProductASessionWhoseCaptureFailsIsNotReady(t *testing.T) {
	tr := (&okChecks{}).tracker()
	tr.Refresh()
	r := newPrigWith(t, func(cfg *streamer.Config) {
		cfg.Ready = tr
		cfg.NewSource = func() (streamer.FrameSource, error) { return nil, errors.New("duplication: access denied") }
	})
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.start()
	r.grant(r.fields("screen"))
	r.aliveWord(pcstatus.Word{Ready: false, Healthy: 60}, 5*time.Second)
	if w := tr.Word(); w.Ready {
		t.Fatalf("the tracker still says %+v", w)
	}
	tr.Refresh() // the capture wait is not over: still not ready
	if w := tr.Word(); w.Ready {
		t.Fatalf("ready again right after a failed session: %+v (%s)", w, tr.Why())
	}
	// It is filed as a CAPTURE failure, which the (passing) encoder check
	// does not clear: not as an encoder failure
	if why := tr.Why(); !strings.HasPrefix(why, "capture: ") {
		t.Fatalf("a session whose source did not open was filed as %q", why)
	}
}
