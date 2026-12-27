// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
)

type plssRow struct {
	Name, Why, Text, Signature string
	After                      *string
}

type plssFixture struct {
	GrantPublic   string `json:"grant_public"`
	Support       int64
	PCPublic      string `json:"pc_public"`
	BoxPrivate    string `json:"box_private"`
	Accepted      []plssRow
	Refused       []plssRow
	RefusedShapes []plssRow `json:"refused_shapes"`
}

type supRig struct {
	t       *testing.T
	f       plssFixture
	s       *Server
	pl      *fakePlat
	box     [32]byte
	now     time.Time
	refused []string
}

func newSupRig(t *testing.T) *supRig {
	t.Helper()
	b, err := os.ReadFile("../plss/testdata/plss-grants.json")
	if err != nil {
		t.Fatal(err)
	}
	r := &supRig{t: t, pl: &fakePlat{policy: "services"}, now: time.Now()}
	if err := json.Unmarshal(b, &r.f); err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(r.hex(r.f.BoxPrivate))
	if err != nil {
		t.Fatal(err)
	}
	r.box = [32]byte(k.PublicKey().Bytes())
	r.s = &Server{P: r.pl, GrantPub: r.hex(r.f.GrantPublic), Device: "s157", Now: func() time.Time { return r.now },
		Support: &Support{ID: r.f.Support, KeySHA: plsg.KeySHA(r.hex(r.f.PCPublic)), Refused: func(w string) { r.refused = append(r.refused, w) }}}
	return r
}

func (r *supRig) hex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

// issued: the fixture's nonces are fixed, so this one is put on the service's list as if it had made it.
func (r *supRig) issued(row plssRow, k grant.Kind) (n [32]byte) {
	for _, l := range strings.Split(row.Text, "\n") {
		if v, ok := strings.CutPrefix(l, "nonce="); ok {
			copy(n[:], r.hex(v))
		}
	}
	if r.s.issued == nil {
		r.s.issued = map[[32]byte]issuedNonce{}
	}
	r.s.issued[n] = issuedNonce{at: r.now, kind: k}
	return n
}

func (r *supRig) give(row plssRow, k grant.Kind) input.Result {
	n := r.issued(row, k)
	wire := append([]byte(row.Text), r.hex(row.Signature)...)
	p := append(append([]byte{}, n[:]...), r.box[:]...)
	typ := byte(TRenew)
	if k == grant.Start {
		typ = TNotice
		p = append(append(p, 4), "s157"...)
	}
	res, _ := r.s.Handle(typ, append(p, wire...))
	return res
}

// Every row of the app's fixture, as the SERVICE meets it.
func TestSupportServiceTakesTheFixtureRowByRow(t *testing.T) {
	r := newSupRig(t)
	if res := r.give(r.f.Accepted[0], grant.Start); res != input.Applied || len(r.pl.notices) != 1 {
		t.Fatalf("start: %v %v", res, r.pl.notices)
	}
	if _, _, rights, live, ok := r.s.View(); !ok || !live || rights != plss.Granted {
		t.Fatalf("registered: %v %v %v", rights, live, ok)
	}
	if res := r.give(r.f.Accepted[1], grant.Renew); res != input.Applied {
		t.Fatalf("renew: %v", res)
	}
	if len(r.refused) != 0 {
		t.Fatalf("good grants were refused: %v", r.refused)
	}
	rows := append(append([]plssRow{}, r.f.Refused...), r.f.RefusedShapes...)
	if len(rows) < 11 {
		t.Fatal("the fixture is empty")
	}
	for _, row := range rows {
		r := newSupRig(t)
		k := grant.Start
		if row.After != nil {
			if res := r.give(r.f.Accepted[0], grant.Start); res != input.Applied {
				t.Fatal(res)
			}
			k = grant.Renew
		}
		shown := len(r.pl.notices)
		if res := r.give(row, k); res != input.BadMAC || len(r.refused) != 1 || len(r.pl.notices) != shown {
			t.Errorf("%s: %v, refused %v, notices %d", row.Name, res, r.refused, len(r.pl.notices)-shown)
		}
	}
}

func TestSupportNonceIsUsedOnceAndExpiryIsNotARefusal(t *testing.T) {
	r := newSupRig(t)
	row := r.f.Accepted[0]
	if res := r.give(row, grant.Start); res != input.Applied {
		t.Fatal(res)
	}
	n := r.issued(row, grant.Start)
	delete(r.s.issued, n) // as after its first use
	p := append(append(append([]byte{}, n[:]...), r.box[:]...), 4)
	p = append(append(append(p, "s157"...), row.Text...), r.hex(row.Signature)...)
	if res, _ := r.s.Handle(TNotice, p); res != input.BadMAC || len(r.refused) != 1 {
		t.Fatalf("the same grant again: %v %v", res, r.refused)
	}
	// the renew's 41 seconds are over: it ran out, nobody forged anything
	r = newSupRig(t)
	r.give(row, grant.Start)
	n = r.issued(r.f.Accepted[1], grant.Renew)
	r.now = r.now.Add(42 * time.Second)
	wire := append([]byte(r.f.Accepted[1].Text), r.hex(r.f.Accepted[1].Signature)...)
	if res, _ := r.s.Handle(TRenew, append(append(append([]byte{}, n[:]...), r.box[:]...), wire...)); res != input.BadMAC || len(r.refused) != 0 {
		t.Fatalf("a renew that came too late: %v %v", res, r.refused)
	}
}

// Nothing starts a helper, and the managed service answers none of support's questions.
func TestSupportHasNoClipboardAndManagedHasNoIdentity(t *testing.T) {
	r := newSupRig(t)
	r.give(r.f.Accepted[0], grant.Start)
	for _, typ := range []byte{TClipPut, TClipGet} {
		if res, _ := r.s.Handle(typ, []byte{0, 65}); res != input.NoRight || r.pl.starts != 0 {
			t.Errorf("%c: %v, %d helpers", typ, res, r.pl.starts)
		}
	}
	m := &Server{P: &fakePlat{}, Device: "t7", Product: &Product{Tunnel: 7}}
	for _, typ := range []byte{TIdentity, TLink} {
		if res, out := m.Handle(typ, nil); res != input.NotInThisBuild || out != nil {
			t.Errorf("managed %c: %v %x", typ, res, out)
		}
	}
	// and a managed service refuses the support grant
	n := issue(t, m, grant.Start)
	row := r.f.Accepted[0]
	m.GrantPub = r.hex(r.f.GrantPublic)
	p := append(append(append([]byte{}, n[:]...), r.box[:]...), 2, 't', '7')
	if res, _ := m.Handle(TNotice, append(append(p, row.Text...), r.hex(row.Signature)...)); res != input.BadMAC {
		t.Errorf("a support grant at a managed service: %v", res)
	}
}

// The key goes to the worker through the pipe, once, and the link word comes back.
func TestSupportIdentityOnceThroughThePipe(t *testing.T) {
	want := SupportIdentity{ID: 157, Session: 3, Ingest: netip.MustParseAddrPort("10.100.0.1:47901")}
	for i := range want.Seed {
		want.Seed[i], want.RelayPub[i], want.GrantPub[i] = byte(i), byte(i+50), byte(i+100)
	}
	var words []byte
	s := &Server{P: &fakePlat{}, Support: &Support{ID: 157, Identity: want, Link: func(w byte) { words = append(words, w) }}}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	go s.Serve(r1, w2)
	c := NewClient(r2, w1)
	got, err := c.SupportIdentity()
	if err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	if len(ed25519.NewKeyFromSeed(got.Seed[:])) != ed25519.PrivateKeySize {
		t.Fatal("no key")
	}
	if _, err := c.SupportIdentity(); err == nil {
		t.Fatal("the identity was given twice")
	}
	if err := c.Link(LinkUp | LinkReady); err != nil || len(words) != 1 || words[0] != LinkUp|LinkReady {
		t.Fatalf("link: %v %v", err, words)
	}
	if err := c.Link(0x80); err == nil {
		t.Fatal("a bit that means nothing was taken")
	}
	w1.Close()
}

func TestSupportNoticeText(t *testing.T) {
	if got, want := SupportNoticeText("Maria P.", "Example IT", "en"), "Maria P. from Example IT can see and control this PC, also permission prompts and the sign-in screen. Locking the PC does not end this. Press End session."; got != want {
		t.Errorf("%q", got)
	}
	if got := SupportNoticeText("Maria", "", "en"); !strings.HasPrefix(got, "Maria can see") {
		t.Errorf("%q", got)
	}
	if got := SupportNoticeText("Μαρία", "Example IT", "el"); !strings.HasPrefix(got, "Μαρία από Example IT: μπορεί") || !strings.Contains(got, "Τέλος συνεδρίας") {
		t.Errorf("%q", got)
	}
}
