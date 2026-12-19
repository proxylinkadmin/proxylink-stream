// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

// The SERVICE's own check of the product's PLSG grants (it never takes the worker's word).
func TestProductServiceNoticeAndRenew(t *testing.T) {
	_, gk, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	box, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var bp [32]byte
	copy(bp[:], box.PublicKey().Bytes())
	pl := &fakePlat{}
	keySHA := plsg.KeySHA(dev.Public().(ed25519.PublicKey))
	s := &Server{P: pl, GrantPub: gk.Public().(ed25519.PublicKey), Device: "t7", Product: &Product{Tunnel: 7, KeySHA: keySHA}}
	sid := "0b6c2f6e-3f7a-4c1e-9d2a-5b8e7c6d4a31"
	s16, _ := plsg.ParseSessionID(sid)
	fields := func(n [32]byte, kind string, rights ...string) plsg.Fields {
		return plsg.Fields{Tunnel: 7, KeySHA: keySHA, Session: sid, Link: 926, Rights: rights, Valid: 360, Nonce: n,
			Who: "Νίκος", Team: "Example MSP", Kind: kind, Box: bp}
	}
	notice := func(n [32]byte, f plsg.Fields) input.Result {
		p := append(append(append([]byte{}, n[:]...), bp[:]...), 2, 't', '7')
		r, _ := s.Handle(TNotice, append(p, plsg.Sign(gk, plsg.Message(f))...))
		return r
	}
	renew := func(n [32]byte, b [32]byte, wire []byte) input.Result {
		r, _ := s.Handle(TRenew, append(append(append([]byte{}, n[:]...), b[:]...), wire...))
		return r
	}
	// every nonce is minted by the service itself, single use
	n0 := issue(t, s, grant.Start)
	// a renew as the first grant: refused, nothing registered
	if r := notice(n0, fields(n0, "renew", "screen", "input")); r != input.BadMAC {
		t.Fatalf("a first renew: %v", r)
	}
	n1 := issue(t, s, grant.Start)
	f := fields(n1, "start", "screen", "input")
	sb, sl, _ := inputkey.Seal(bp, s16, make([]byte, 32))
	f.SBox, f.Sealed = &sb, sl[:]
	// another tunnel's grant
	ft := f
	ft.Tunnel = 8
	if r := notice(n1, ft); r != input.BadMAC {
		t.Fatalf("another tunnel: %v", r)
	}
	n1 = issue(t, s, grant.Start)
	f.Nonce = n1
	if r := notice(n1, f); r != input.Applied || len(pl.notices) != 1 {
		t.Fatalf("start: %v %v", r, pl.notices)
	}
	if pl.marks[0] == "" {
		t.Fatal("no mark")
	}
	// renew: same rights moves on; another box is refused; a second start refused; other rights END
	n2, n3, n4 := issue(t, s, grant.Renew), issue(t, s, grant.Renew), issue(t, s, grant.Renew)
	if r := renew(n2, bp, plsg.Sign(gk, plsg.Message(fields(n2, "renew", "screen", "input")))); r != input.Applied {
		t.Fatalf("renew: %v", r)
	}
	var other [32]byte
	other[0] = 9
	if r := renew(n3, other, plsg.Sign(gk, plsg.Message(fields(n3, "renew", "screen", "input")))); r != input.BadBody {
		t.Fatalf("another box: %v", r)
	}
	fs := f
	fs.Nonce = n3
	if r := renew(n3, bp, plsg.Sign(gk, plsg.Message(fs))); r != input.BadMAC {
		t.Fatalf("a second start as a renew: %v", r)
	}
	if r := renew(n4, bp, plsg.Sign(gk, plsg.Message(fields(n4, "", "screen")))); r != input.RightsChanged {
		t.Fatalf("other rights: %v", r)
	}
	n5 := issue(t, s, grant.Renew)
	if r := renew(n5, bp, plsg.Sign(gk, plsg.Message(fields(n5, "renew", "screen", "input")))); r != input.NoRight {
		t.Fatalf("after the end: %v", r)
	}
	_ = grant.View
}

// issue: a nonce from the service's own 'K' door.
func issue(t *testing.T, s *Server, k grant.Kind) [32]byte {
	t.Helper()
	r, p := s.Handle(TNonce, []byte{byte(k)})
	if r != input.Applied || len(p) != 32 {
		t.Fatalf("no nonce: %v %x", r, p)
	}
	return [32]byte(p)
}

// productRig: a product service with a clock the test moves, and helpers for its two doors.
type productRig struct {
	s      *Server
	pl     *fakePlat
	gk     ed25519.PrivateKey
	keySHA string
	bp     [32]byte
	sid    string
	clock  time.Time
}

func newProductRig(t *testing.T) *productRig {
	_, gk, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	box, _ := ecdh.X25519().GenerateKey(rand.Reader)
	r := &productRig{pl: &fakePlat{}, gk: gk, keySHA: plsg.KeySHA(dev.Public().(ed25519.PublicKey)),
		sid: "0b6c2f6e-3f7a-4c1e-9d2a-5b8e7c6d4a31", clock: time.Now()}
	copy(r.bp[:], box.PublicKey().Bytes())
	r.s = &Server{P: r.pl, GrantPub: gk.Public().(ed25519.PublicKey), Device: "t7", Product: &Product{Tunnel: 7, KeySHA: r.keySHA},
		Now: func() time.Time { return r.clock }}
	return r
}

func (r *productRig) wire(n [32]byte, kind string) []byte {
	return plsg.Sign(r.gk, plsg.Message(plsg.Fields{Tunnel: 7, KeySHA: r.keySHA, Session: r.sid, Link: 926, Rights: []string{"screen"},
		Valid: 360, Nonce: n, Who: "Maria", Kind: kind, Box: r.bp}))
}

func (r *productRig) notice(n [32]byte, wire []byte) input.Result {
	p := append(append(append([]byte{}, n[:]...), r.bp[:]...), 2, 't', '7')
	res, _ := r.s.Handle(TNotice, append(p, wire...))
	return res
}

func (r *productRig) renew(n [32]byte, wire []byte) input.Result {
	res, _ := r.s.Handle(TRenew, append(append(append([]byte{}, n[:]...), r.bp[:]...), wire...))
	return res
}

// A start grant the worker once saw, presented again, is refused; so is a
// grant over a nonce the service never minted (a captured grant from last month).
func TestProductServiceRefusesReplayedStart(t *testing.T) {
	r := newProductRig(t)
	n := issue(t, r.s, grant.Start)
	w := r.wire(n, "")
	if res := r.notice(n, w); res != input.Applied {
		t.Fatalf("start: %v", res)
	}
	r.s.endSession(false)
	if res := r.notice(n, w); res != input.BadMAC {
		t.Fatalf("the same start again: %v, want refused", res)
	}
	var never [32]byte
	never[0] = 1
	if res := r.notice(never, r.wire(never, "")); res != input.BadMAC {
		t.Fatalf("a nonce the service never minted: %v, want refused", res)
	}
	if len(r.pl.notices) != 1 {
		t.Fatalf("notices shown: %d, want 1", len(r.pl.notices))
	}
	// a renew nonce does not open a start
	nr := issue(t, r.s, grant.Renew)
	if res := r.notice(nr, r.wire(nr, "")); res != input.BadMAC {
		t.Fatalf("a renew nonce as a start: %v", res)
	}
}

// An old renew of the running session extends nothing.
func TestProductServiceRefusesReplayedRenew(t *testing.T) {
	r := newProductRig(t)
	n := issue(t, r.s, grant.Start)
	if res := r.notice(n, r.wire(n, "")); res != input.Applied {
		t.Fatalf("start: %v", res)
	}
	nr := issue(t, r.s, grant.Renew)
	w := r.wire(nr, "")
	if res := r.renew(nr, w); res != input.Applied {
		t.Fatalf("renew: %v", res)
	}
	_, _, _, live, _ := r.s.View()
	if !live {
		t.Fatal("not live after the renew")
	}
	r.clock = r.clock.Add(300 * time.Second)
	if res := r.renew(nr, w); res != input.BadMAC {
		t.Fatalf("the same renew again: %v, want refused", res)
	}
	r.clock = r.clock.Add(61 * time.Second) // past the first renew's 360 s from ITS issue
	if _, _, _, live, _ := r.s.View(); live {
		t.Fatal("the record outlived its last fresh renew")
	}
}

// The validity counts from the SERVICE's issue time, not from when the grant reached it, and a
// nonce waits at most NonceLife.
func TestProductServiceValidityFromIssue(t *testing.T) {
	r := newProductRig(t)
	n := issue(t, r.s, grant.Start)
	r.clock = r.clock.Add(NonceLife + time.Second)
	if res := r.notice(n, r.wire(n, "")); res != input.BadMAC {
		t.Fatalf("a nonce older than NonceLife: %v", res)
	}
	n = issue(t, r.s, grant.Start)
	r.clock = r.clock.Add(30 * time.Second)
	if res := r.notice(n, r.wire(n, "")); res != input.Applied {
		t.Fatalf("start: %v", res)
	}
	r.clock = r.clock.Add(331 * time.Second) // 361 s after the issue, 331 after receipt
	if _, _, _, live, _ := r.s.View(); live {
		t.Fatal("validity counted from receipt, not from the service's issue")
	}
	// at most MaxIssued outstanding; the kind byte is closed
	for i := 0; i < 3*MaxIssued; i++ {
		issue(t, r.s, grant.Renew)
	}
	if len(r.s.issued) > MaxIssued {
		t.Fatalf("%d nonces held", len(r.s.issued))
	}
	if res, _ := r.s.Handle(TNonce, []byte{9}); res != input.BadBody {
		t.Fatalf("kind 9: %v", res)
	}
	// the older protocol's service mints none
	proto := &Server{P: r.pl}
	if res, _ := proto.Handle(TNonce, []byte{byte(grant.Start)}); res != input.BadBody {
		t.Fatalf("older protocol: %v", res)
	}
}
