// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// The FIRST person of a picture on a PC with seats.

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// A guest who is alone and only watches is told when the PC is locked and unlocked, and nothing else about input.
func TestSeatsAGuestAloneHearsThatThePCIsLocked(t *testing.T) {
	r := newCrowd(t, nil)
	g := r.comes(0, "screen,guest")
	g.has("a state", func() bool { return g.st.Desktop == "Default" && g.st.W != 0 })
	for _, d := range []string{"Winlogon", "Default"} {
		r.inj.setDesk(d)
		g.has(d, func() bool { return g.st.Desktop == d })
	}
	r.l.mu.Lock()
	order := g.order
	r.l.mu.Unlock()
	if strings.Trim(order, "i") != "NH" || !strings.HasPrefix(order, "NHi") {
		t.Fatalf("the PC said %q", order)
	}
	if did := r.did(); len(did) != 0 {
		t.Fatalf("something went to Windows\n%s", strings.Join(did, "\n"))
	}
	// somebody who works comes in: they type, the guest still hears
	time.Sleep(input.SecureSettle + 200*time.Millisecond) // who comes in the first second has to click first
	a := r.comes(1, "screen,input")
	a.types(scA)
	r.inj.setDesk("Winlogon")
	g.has("locked beside somebody", func() bool { return g.st.Desktop == "Winlogon" })
}

// A member who only watches is told nothing (as always), and a guest who joins them is told whether the PC is locked.
func TestSeatsAWatchingGuestBesideAWatchingMember(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen")
	r.inj.setDesk("Winlogon")
	g := r.comes(1, "screen,guest")
	g.has("locked", func() bool { return g.st.Desktop == "Winlogon" })
	r.inj.setDesk("Default")
	g.has("unlocked", func() bool { return g.st.Desktop == "Default" })
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if a.order != "NH" || len(r.l.did) != 0 {
		t.Fatalf("the first one heard %q\n%s", a.order, strings.Join(r.l.did, "\n"))
	}
}

// A start that fails before the PC's hello is answered "refused" at once, and no Stop comes: also for the second
// picture of a connection, where the server drops a Stop. The PC takes the next start.
func TestSeatsAStartThatFailsBeforeTheHelloIsRefused(t *testing.T) {
	var noSource, noUDP, away atomic.Bool
	for _, c := range []struct {
		name string
		do   func(*crowdRig, bool)
		want string
	}{
		{"the source", func(_ *crowdRig, on bool) { noSource.Store(on) }, "no screen"},
		{"the media socket", func(_ *crowdRig, on bool) { noUDP.Store(on) }, "udp: "},
		{"the notice", func(r *crowdRig, on bool) { r.plat.mu.Lock(); r.plat.first = on; r.plat.mu.Unlock() }, "the notice could not be shown"},
		{"the console went away", func(_ *crowdRig, on bool) { away.Store(on) }, streamer.ErrConsoleMoved.Error()},
	} {
		c := c
		ok := t.Run(c.name, func(t *testing.T) {
			r := newCrowdNow(t, func(cfg *streamer.Config) {
				open, dial := cfg.NewSource, cfg.DialUDP
				cfg.NewSource = func() (streamer.FrameSource, error) {
					if noSource.Load() {
						return nil, errors.New("no screen")
					}
					if away.Load() {
						time.Sleep(200 * time.Millisecond) // the console's watcher is quicker
					}
					return open()
				}
				cfg.DialUDP = func(a netip.AddrPort) (net.Conn, error) {
					if noUDP.Load() {
						return nil, errors.New("no way out")
					}
					if dial != nil {
						return dial(a)
					}
					return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(a))
				}
				cfg.HasConsole = func() bool { return !away.Load() }
			})
			a := r.comes(0, member)
			a.say(pcctl.TypeStop, []byte("closed"))
			r.until("the first picture's end", func() bool { return len(r.l.note) > 0 && r.l.note[len(r.l.note)-1] == "end" })
			c.do(r, true)
			b := r.somebody(0, member)
			b.askSeat()
			from := time.Now()
			b.grant(nil)
			b.has("a refusal", func() bool { return b.refused != "" })
			if d := time.Since(from); d > 2*time.Second {
				t.Errorf("it took %v", d)
			}
			c.do(r, false)
			b.say(pcctl.TypeStop, []byte("refused")) // as ingest answers
			d := r.comes(0, member)
			d.types(scA)
			r.l.mu.Lock()
			defer r.l.mu.Unlock()
			// The nonce is the first word for this one: an input state before it is the picture's before.
			if b.order[strings.Index(b.order, "N"):] != "NE" || !strings.Contains(b.refused, c.want) {
				t.Fatalf("the PC said %q: %q", b.order, b.refused)
			}
		})
		if !ok {
			return
		}
	}
}

// A PC without seats says what it always said.
func TestAStartThatFailsWithoutSeatsIsAStop(t *testing.T) {
	r := newPrigWith(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) { return nil, errors.New("no screen") }
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen"), r.box))
	r.stopped("no screen")
}
