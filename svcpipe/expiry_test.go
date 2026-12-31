// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

type started struct {
	sid [grant.SessionLen]byte
	box [grant.BoxLen]byte
	pk  *ecdh.PrivateKey
}

// startFor registers a session whose grant expires at exp.
func (f *fx) startFor(t *testing.T, r grant.Rights, exp time.Time) started {
	t.Helper()
	var s started
	n, _ := grant.NewNonce()
	s.pk, s.box, _ = grant.NewBox()
	rand.Read(s.sid[:])
	g := grant.Grant{Session: s.sid, Link: 926, Rights: r, Expiry: exp.Unix(), Kind: grant.Start, Name: "Anna"}
	w, _, err := grant.Issue(f.priv, n, "pc-588", s.box, g)
	if err != nil {
		t.Fatal(err)
	}
	p := append(append(append([]byte{}, n[:]...), s.box[:]...), byte(len("pc-588")))
	p = append(append(p, "pc-588"...), w[:]...)
	if res, _ := f.srv.Handle(TNotice, p); res != input.Applied {
		t.Fatalf("start: %s", res)
	}
	return s
}

// renewMsg: the TRenew payload for a renew grant of s (or a forged variant).
func (f *fx) renewMsg(t *testing.T, s started, r grant.Rights, exp time.Time, kind grant.Kind) []byte {
	t.Helper()
	n, _ := grant.NewNonce()
	g := grant.Grant{Session: s.sid, Link: 926, Rights: r, Expiry: exp.Unix(), Kind: kind}
	if kind == grant.Start {
		g.Name = "Anna"
	}
	w, _, err := grant.Issue(f.priv, n, "pc-588", s.box, g)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(append([]byte{}, n[:]...), s.box[:]...), w[:]...)
}

// Ctrl+Alt+Del two hours after a 1-minute grant expired
// was SENT. The service now refuses past expiry + its skew, which is the
// worker's (streamer.DefaultGrantSkew; here the fixture's 1 minute).
func TestServiceRefusesAfterExpiry(t *testing.T) {
	f := newFx(t)
	f.plat.helper = func(r io.Reader, w io.Writer) {
		_ = ServeHelper(r, w, func([]uint16) error { return nil }, func() ([]uint16, uint32, error) { return []uint16{'x'}, 7, nil })
	}
	f.startFor(t, grant.View|grant.Input|grant.ClipToPC|grant.ClipFromPC, f.now.Add(time.Minute))

	// inside expiry + skew: allowed
	f.now = f.now.Add(time.Minute + 50*time.Second)
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Applied {
		t.Fatalf("inside the skew: %s", r)
	}
	// two hours later: the probe
	f.now = f.now.Add(2 * time.Hour)
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Expired || f.plat.sent != 1 || f.srv.Counts.SASRefusedExpired != 1 {
		t.Fatalf("SAS after expiry: %s sent %d", r, f.plat.sent)
	}
	if r, _ := f.srv.Handle(TClipGet, nil); r != input.Expired {
		t.Fatalf("clipboard get after expiry: %s", r)
	}
	if r, _ := f.srv.Handle(TClipPut, unitsBytes([]uint16{'a'})); r != input.Expired {
		t.Fatalf("clipboard put after expiry: %s", r)
	}
	if f.plat.starts != 0 {
		t.Fatal("a helper was started for an expired grant")
	}
}

// A renew is verified BY THE SERVICE and moves the expiry forward;
// anything not a renew of THIS session is refused. (A renew with OTHER rights
// ends the record: TestARenewWithOtherRightsEndsTheServiceRecord.)
func TestRenewExtendsTheServiceRecord(t *testing.T) {
	f := newFx(t)
	f.plat.helper = func(r io.Reader, w io.Writer) {
		_ = ServeHelper(r, w, func([]uint16) error { return nil }, func() ([]uint16, uint32, error) { return []uint16{'x'}, 7, nil })
	}
	all := grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC
	s := f.startFor(t, all, f.now.Add(time.Minute))

	// a renew with the same rights that runs 10 minutes
	if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, s, all, f.now.Add(10*time.Minute), grant.Renew)); r != input.Applied {
		t.Fatalf("renew: %s", r)
	}
	if r, _ := f.srv.Handle(TClipGet, nil); r != input.Applied {
		t.Fatalf("clipboard after a same-rights renew: %s", r)
	}
	// the expiry moved: SAS 5 minutes later (past the first grant + skew) still goes
	f.now = f.now.Add(5 * time.Minute)
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Applied {
		t.Fatalf("SAS inside the renewed grant: %s", r)
	}

	// refused: another session's renew, another box, a start grant, a forged one
	other := s
	rand.Read(other.sid[:])
	if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, other, all, f.now.Add(time.Hour), grant.Renew)); r != input.BadMAC {
		t.Fatalf("another session's renew: %s", r)
	}
	ob := s
	_, ob.box, _ = grant.NewBox()
	if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, ob, all, f.now.Add(time.Hour), grant.Renew)); r != input.BadBody {
		t.Fatalf("another box: %s", r)
	}
	if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, s, all, f.now.Add(time.Hour), grant.Start)); r != input.BadMAC {
		t.Fatalf("a start grant as renew: %s", r)
	}
	m := f.renewMsg(t, s, all, f.now.Add(time.Hour), grant.Renew)
	m[len(m)-1] ^= 1
	if r, _ := f.srv.Handle(TRenew, m); r != input.BadMAC {
		t.Fatalf("a forged renew: %s", r)
	}
	// none of those moved the expiry: past 10 min + skew it is refused
	f.now = f.now.Add(7 * time.Minute)
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Expired {
		t.Fatalf("a refused renew extended the grant: %s", r)
	}
	// a renew with no registered session
	f.srv.Handle(TEnd, []byte{0})
	if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, s, all, f.now.Add(time.Hour), grant.Renew)); r != input.NoRight {
		t.Fatalf("renew after the end: %s", r)
	}
}

// The service answers a clipboard get after the
// worker stopped waiting, then refuses Ctrl+Alt+Del by policy. Before the fix
// the worker took the stale clipboard answer as the SAS's and reported
// "applied". Now the late answer's id is not the SAS request's: dropped.
func TestAStaleAnswerIsDropped(t *testing.T) {
	toSvcR, toSvcW := io.Pipe()
	toWkR, toWkW := io.Pipe()
	defer toSvcW.Close()
	defer toWkW.Close()
	c := NewClient(toWkR, toSvcW)
	c.Wait = 150 * time.Millisecond
	go func() { // a slow, then honest, fake service
		var late []byte
		for {
			typ, p, err := ReadFrame(toSvcR, MaxPayload)
			if err != nil {
				return
			}
			id := p[:4]
			switch typ {
			case TClipGet:
				time.Sleep(300 * time.Millisecond) // past the worker's wait
				late = append(append([]byte{}, id...), byte(input.Applied), 0, 'h', 0, 'i')
				// it is sent just before the next answer, as a slow service would
			case TSAS:
				if late != nil {
					_ = WriteFrame(toWkW, TAnswer, late)
				}
				_ = WriteFrame(toWkW, TAnswer, append(append([]byte{}, id...), byte(input.SASPolicy)))
			}
		}
	}()
	if u, _, r := c.ClipGet(); r != input.Busy || u != nil {
		t.Fatalf("clipboard get past the wait: %v %s", u, r)
	}
	if r := c.SAS(); r != input.SASPolicy {
		t.Fatalf("SAS took another request's answer: %s", r)
	}
	if c.Dropped != 1 {
		t.Fatalf("dropped %d stale answers, want 1", c.Dropped)
	}
}

// The server echoes the id it was sent, through Serve.
func TestServeEchoesTheRequestID(t *testing.T) {
	f := newFx(t)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _ = f.srv.Serve(inR, outW); outW.Close() }()
	id := binary.BigEndian.AppendUint32(nil, 0xdeadbeef)
	go func() { _ = WriteFrame(inW, TPolicy, id) }()
	typ, p, err := ReadFrame(outR, MaxPayload)
	if err != nil || typ != TAnswer || binary.BigEndian.Uint32(p) != 0xdeadbeef || input.Result(p[4]) != input.Applied || string(p[5:]) != "services" {
		t.Fatalf("answer %q %x %v", typ, p, err)
	}
	// a request with no id ends the connection
	go func() { _ = WriteFrame(inW, TPolicy, []byte{1, 2}) }()
	if _, _, err := ReadFrame(outR, MaxPayload); err == nil {
		t.Fatal("a request with no id was answered")
	}
	inW.Close()
}
