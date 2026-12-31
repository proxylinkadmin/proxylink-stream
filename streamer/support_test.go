// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/screens"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

type supportRig struct {
	*prig
	console atomic.Uint32
	link    atomic.Uint32
}

const supportID = 4242 // the same number as the tunnel's: only the label and the names differ

func newSupportRig(t *testing.T, change func(*streamer.Config)) *supportRig {
	r := &supportRig{}
	r.console.Store(1)
	r.prig = newPrigDev(t, streamer.SupportDeviceID(supportID), func(c *streamer.Config) {
		c.Product = nil
		c.Support = &streamer.Support{ID: supportID, Session: 1, Console: r.console.Load,
			Redial: func() time.Duration { return 20 * time.Millisecond },
			Link:   func(w byte) error { r.link.Store(uint32(w)); return nil }}
		if change != nil {
			change(c)
		}
	})
	return r
}

func (r *supportRig) text(kind string, valid int) map[string]string {
	sha := plsg.KeySHA(r.dev.Public().(ed25519.PublicKey))
	m := map[string]string{"support": strconv.Itoa(supportID), "key": sha, "session": plsg.UUID(r.sess),
		"rights": "screen,input", "valid": strconv.Itoa(valid), "nonce": hex.EncodeToString(r.nonce[:]), "who": "Maria", "team": "Example IT",
		"kind": kind, "box": hex.EncodeToString(r.box[:]), "sbox": "", "sealed": ""}
	if kind == "start" {
		sb, sl, err := inputkey.Seal(r.box, r.sess, bytes.Repeat([]byte{9}, 32))
		if err != nil {
			r.t.Fatal(err)
		}
		m["sbox"], m["sealed"] = hex.EncodeToString(sb[:]), hex.EncodeToString(sl[:])
	}
	return m
}

func (r *supportRig) send(m map[string]string) {
	r.t.Helper()
	msg := plss.Message(m)
	if err := r.srv.Write(pcctl.TypeGrant, append(msg, ed25519.Sign(r.gkey, msg)...)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *supportRig) waitLink(want byte) {
	r.t.Helper()
	for i := 0; byte(r.link.Load())&want != want; i++ {
		if i > 800 {
			r.t.Fatalf("link word %x, want %x in it", r.link.Load(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSupportStartsRenewsAndRunsOut(t *testing.T) {
	r := newSupportRig(t, nil)
	r.waitLink(svcpipe.LinkUp)
	r.start()
	r.send(r.text("start", 3))
	r.running()
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	r.send(r.text("renew", 4)) // four seconds, and nobody renews it
	go func() {
		for r.srv.Write(pcctl.TypeAlive, nil) == nil { // the server is there all the while
			time.Sleep(500 * time.Millisecond)
		}
	}()
	r.stopped("")
	r.waitLink(svcpipe.LinkRanOut)
	if byte(r.link.Load())&svcpipe.LinkRefused != 0 {
		t.Fatal("a grant that ran out was called refused")
	}
}

// The same with a server that fell silent: that is a lost connection, not a missing renewal.
func TestSupportSilentLineIsNotNoRenewal(t *testing.T) {
	r := newSupportRig(t, nil)
	r.start()
	r.send(r.text("start", 7)) // the line counts as silent after five seconds
	r.running()
	time.Sleep(8500 * time.Millisecond)
	if w := byte(r.link.Load()); w&svcpipe.LinkRanOut != 0 {
		t.Fatalf("link word %x", w)
	}
}

func TestSupportRefusesAManagedGrant(t *testing.T) {
	r := newSupportRig(t, nil)
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box)) // a good PLSG text, same number, same key
	r.refusedNothingCaptured("")
	r.waitLink(svcpipe.LinkRefused)
}

func TestSupportSecondStartEnds(t *testing.T) {
	r := newSupportRig(t, nil)
	r.start()
	r.send(r.text("start", 60))
	r.running()
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	r.send(r.text("start", 60))
	r.stopped("renew refused")
	r.waitLink(svcpipe.LinkRefused)
}

// A managed PC refuses the support text, as before this mode existed.
func TestProductRefusesASupportGrant(t *testing.T) {
	r := newPrig(t)
	r.start()
	s := &supportRig{prig: r}
	s.send(s.text("start", 60))
	r.refusedNothingCaptured("")
}

// Ready goes to the service when the status word that says it went out, and stays.
func TestSupportReadyIsWhatTheServerWasTold(t *testing.T) {
	no := (&okChecks{conErr: errors.New("another session has the console")}).tracker()
	no.Refresh()
	n := newSupportRig(t, func(c *streamer.Config) { c.Ready = no })
	n.aliveWord(pcstatus.Word{Ready: false, Healthy: 60}, 3*time.Second)
	n.waitLink(svcpipe.LinkUp)
	time.Sleep(200 * time.Millisecond)
	if byte(n.link.Load())&svcpipe.LinkReady != 0 {
		t.Fatal("ready while the worker said not ready")
	}
	yes := (&okChecks{}).tracker()
	yes.Refresh()
	r := newSupportRig(t, func(c *streamer.Config) { c.Ready = yes })
	r.aliveWord(pcstatus.Word{Ready: true, Healthy: 60}, 3*time.Second)
	r.waitLink(svcpipe.LinkReady)
	r.srv.Close()
	for i := 0; i < 100 && byte(r.link.Load())&svcpipe.LinkUp != 0; i++ {
		time.Sleep(5 * time.Millisecond) // it dials again at once: a short down may not be seen, which is fine
	}
	if byte(r.link.Load())&svcpipe.LinkReady == 0 {
		t.Fatal("ready was forgotten with the connection")
	}
}

// Support has a plain redial; the managed rule is asked for nothing and is what it was.
func TestSupportRedialsWithItsOwnRule(t *testing.T) {
	var dials atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := streamer.New(streamer.Config{Server: netip.MustParseAddrPort("10.100.0.1:47901"), Device: "s7",
		Priv: ed25519.NewKeyFromSeed(make([]byte, 32)), RelayPub: make([]byte, 32), GrantPub: make([]byte, 32),
		BackoffMin: time.Hour, BackoffMax: time.Hour, // would be one dial in this test
		Dial: func(context.Context, string) (net.Conn, error) {
			if dials.Add(1) == 20 {
				cancel()
			}
			return nil, net.ErrClosed
		},
		Support: &streamer.Support{ID: 7, Session: 1, Console: func() uint32 { return 1 },
			Redial: func() time.Duration { return time.Millisecond }, Link: func(byte) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("only %d dials", dials.Load())
	}
}

// A session of Remote Desktop: its own answer decides, and the console's is not asked, whoever has it. When it is not
// in front of its person any more the picture stops.
func TestASessionOfRemoteDesktopIsPinnedByItsOwnAnswer(t *testing.T) {
	var shown atomic.Bool
	shown.Store(true)
	r := newSupportRig(t, func(c *streamer.Config) {
		c.Support.Shown = shown.Load
		c.Support.Console = func() uint32 { t.Error("the console was asked"); return 1 }
	})
	r.start()
	r.send(r.text("start", 60))
	r.running()
	shown.Store(false)
	r.stopped("")
}

// A support session on a PC with two screens of one size: the main one first, the other when it is asked for, in one
// message with the frame it starts at. A support PC that lists its screens says so in its hello.
func TestSupportSessionShowsAnotherScreenWhenAsked(t *testing.T) {
	src := newTwoScreens()
	r := newSupportRig(t, func(c *streamer.Config) {
		c.NewSource = func() (streamer.FrameSource, error) { return src, nil }
		c.NewInjector = func() (input.Injector, error) { return nilInj{}, nil }
	})
	r.start()
	r.send(r.text("start", 60))
	s := &screenRig{prig: r.prig, src: src}
	key := bytes.Repeat([]byte{9}, 32)
	s.seal, s.gate = input.NewSealer(r.sess, key), input.NewGate(r.sess, input.IngestKey(key), input.RightInput)
	if h := s.hello(); h.Outputs != 1 {
		t.Fatalf("hello %+v", h)
	}
	first := s.state("the first list", func(s said) bool { return s.ok })
	if first.list.Shown != 1 || len(first.list.Outputs) != 2 {
		t.Fatalf("%+v", first)
	}
	s.ask(2)
	now := s.state("screen 2 shown", func(s said) bool { return s.ok && s.list.Shown == 2 })
	if now.list.Why != screens.WhyAsked || now.st.Gen == first.st.Gen || !screens.AtOrAfter(now.list.FirstTS, first.list.FirstTS) {
		t.Fatalf("%+v", now)
	}
	src.unplug()
	if back := s.state("screen 2 gone", func(s said) bool { return s.ok && len(s.list.Outputs) == 1 }); back.list.Shown != 1 || back.list.Why != screens.WhyLost {
		t.Fatalf("%+v", back)
	}
}
