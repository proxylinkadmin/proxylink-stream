// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// slowNonce: a service that is slow with the renew's nonce, as its pipe may be (svcpipe.AnswerWait).
type slowNonce struct {
	nonceSvc
	late atomic.Int64
}

func (s *slowNonce) Nonce(k grant.Kind) ([32]byte, error) {
	if k == grant.Renew {
		time.Sleep(time.Duration(s.late.Load()))
	}
	return s.nonceSvc.Nonce(k)
}

// The renew's nonce is made 2 s after the server's last
// word, the line is silent for 6.2 s, then the grant and a key typed in the silence arrive together. The
// grant is taken, the key is not. A renew asked after the line came back does switch input on.
func TestProductARenewMadeInASilenceDoesNotSwitchInputOn(t *testing.T) {
	svc := &slowNonce{}
	svc.late.Store(int64(2 * time.Second))
	inj := &applied{}
	r := newPrigWith(t, func(c *streamer.Config) {
		c.Service = svc
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
	})
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.running()
	seal := input.NewSealer(r.sess, bytes.Repeat([]byte{9}, 32))
	gate := input.NewGate(r.sess, input.IngestKey(bytes.Repeat([]byte{9}, 32)), byte(grant.View|grant.Input))
	press := func(scan uint16) (seq uint64) {
		t.Helper()
		ch, m := seal.Seal(input.Event{Kind: input.KindKey, Flags: input.FlagDown, Scan: scan})
		fwd, _, seq, res := gate.Check(ch, m, time.Now())
		if fwd == nil {
			t.Fatalf("gate: %v", res)
		}
		if err := r.srv.Write(pcctl.TypeInput, fwd); err != nil {
			t.Fatal(err)
		}
		return seq
	}
	answer := func(seq uint64) input.Result {
		t.Helper()
		for {
			_, p := r.next(pcctl.TypeAck)
			for _, a := range input.ParseAcks(p) {
				if a.Ch == input.ChanIn && a.Seq == seq {
					return a.Result
				}
			}
		}
	}
	renew := func() {
		t.Helper()
		f := r.fields("screen", "input")
		f.Kind = "renew"
		r.grant(f)
	}

	quiet := time.Now()
	_ = r.srv.Write(pcctl.TypeRenew, nil) // the last word before the silence
	r.nonceIn()
	if d := time.Since(quiet); d < 1900*time.Millisecond || d > 4*time.Second {
		t.Fatalf("the nonce came after %s", d)
	}
	time.Sleep(time.Until(quiet.Add(6200 * time.Millisecond)))
	renew()
	if res := answer(press(0x1E)); res != input.Stopped || inj.n.Load() != 0 {
		t.Fatalf("a key typed in the silence: %v, %d applied", res, inj.n.Load())
	}
	if r.agent.C.GrantRefused.Load() != 0 {
		t.Fatal("the grant was refused: this tests nothing")
	}

	svc.late.Store(0)
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	renew()
	if res := answer(press(0x1F)); res != input.Applied || inj.n.Load() != 1 {
		t.Fatalf("a key after a renew on the line that is back: %v, %d applied", res, inj.n.Load())
	}
}

// applied: an injector that counts the key-downs that reached it.
type applied struct{ n atomic.Int64 }

func (a *applied) Desktop() string      { return "Default" }
func (a *applied) Approve(string) error { return nil }
func (a *applied) Key(_ uint16, _, down bool) error {
	if down {
		a.n.Add(1)
	}
	return nil
}
func (a *applied) Text([]uint16) error                         { return nil }
func (a *applied) Move(x, y int32) error                       { return nil }
func (a *applied) Button(byte, bool, bool, int32, int32) error { return nil }
func (a *applied) Wheel(int16, int16, int32, int32) error      { return nil }
func (a *applied) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, input.Rect{W: 320, H: 180}, true
}
func (a *applied) Layout() uint16 { return 0 }
