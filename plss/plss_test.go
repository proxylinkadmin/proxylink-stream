// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package plss

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

type row struct {
	Name, Why, Text, Signature string
	After                      *string
}

type fixture struct {
	GrantSeed     string `json:"grant_seed"`
	GrantPublic   string `json:"grant_public"`
	Support       int64
	Session       string
	PCPublic      string `json:"pc_public"`
	BoxPrivate    string `json:"box_private"`
	InputKey      string `json:"input_key"`
	Accepted      []row
	Refused       []row
	RefusedShapes []row `json:"refused_shapes"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T) fixture {
	t.Helper()
	b, err := os.ReadFile("testdata/plss-grants.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Accepted) != 8 || len(f.Refused) != 10 || len(f.RefusedShapes) == 0 {
		t.Fatalf("the fixture has %d accepted, %d refused and %d shape rows", len(f.Accepted), len(f.Refused), len(f.RefusedShapes))
	}
	return f
}

func (r row) wire(t *testing.T) []byte { return append([]byte(r.Text), unhex(t, r.Signature)...) }

// nonceOf: the nonce line as it stands in the text, so a row that must fail for another reason is
// not refused for its nonce.
func (r row) nonceOf(t *testing.T) (n [32]byte) {
	for _, l := range strings.Split(r.Text, "\n") {
		if v, ok := strings.CutPrefix(l, "nonce="); ok {
			copy(n[:], unhex(t, v))
		}
	}
	return n
}

func (f fixture) expect(t *testing.T, r row, at time.Time) Expect {
	s, ok := plsg.ParseSessionID(f.Session)
	if !ok {
		t.Fatal("session")
	}
	k, err := ecdh.X25519().NewPrivateKey(unhex(t, f.BoxPrivate))
	if err != nil {
		t.Fatal(err)
	}
	kind := grant.Start
	if r.After != nil {
		kind = grant.Renew
	}
	return Expect{Support: f.Support, KeySHA: plsg.KeySHA(unhex(t, f.PCPublic)), Session: s, Nonce: r.nonceOf(t),
		Box: [32]byte(k.PublicKey().Bytes()), Kind: kind, IssuedAt: at, Now: at.Add(time.Second)}
}

func TestEveryRowOfTheFixture(t *testing.T) {
	f := load(t)
	pub := ed25519.PublicKey(unhex(t, f.GrantPublic))
	at := time.Now()
	rights := map[grant.Rights]int{}
	for _, r := range f.Accepted {
		g, err := Verify(pub, r.wire(t), f.expect(t, r, at))
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		_, line, _ := strings.Cut(r.Text, "\nrights=")
		line, _, _ = strings.Cut(line, "\n")
		want := map[string]grant.Rights{"screen,input": Granted, "screen,input,files": Granted | grant.Files,
			"screen,input,clipboard":       Granted | grant.ClipToPC | grant.ClipFromPC,
			"screen,input,files,clipboard": Granted | grant.Files | grant.ClipToPC | grant.ClipFromPC}[line]
		if want == 0 || g.Rights != want {
			t.Fatalf("%s: rights %v", r.Name, g.Rights)
		}
		rights[want]++
		if g.Expiry != at.Add(g.Valid) || g.Who == "" {
			t.Fatalf("%s: %+v", r.Name, g)
		}
		if g.Kind == grant.Start {
			box, _ := ecdh.X25519().NewPrivateKey(unhex(t, f.BoxPrivate))
			key, err := OpenKey(g, box)
			if err != nil || hex.EncodeToString(key) != f.InputKey {
				t.Fatalf("%s: the input key: %x %v", r.Name, key, err)
			}
		}
	}
	if rights[Granted] != 2 || rights[GrantedFiles] != 2 || rights[GrantedClipboard] != 2 || rights[GrantedFilesClipboard] != 2 {
		t.Fatalf("a start and a renew of each: %v", rights)
	}
	why := map[string]error{"signature": ErrSignature, "label": ErrLabel, "shape": ErrShape, "kind": ErrKind}
	for _, r := range append(f.Refused, f.RefusedShapes...) {
		want, ok := why[r.Why]
		if !ok {
			t.Fatalf("%s: the fixture's word %q is not known here", r.Name, r.Why)
		}
		if _, err := Verify(pub, r.wire(t), f.expect(t, r, at)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", r.Name, err, want)
		}
	}
}

// What the grant names is compared with what the PC knows, one thing at a time.
func TestOnlyWhatThisPCKnows(t *testing.T) {
	f := load(t)
	pub := ed25519.PublicKey(unhex(t, f.GrantPublic))
	r, at := f.Accepted[0], time.Now()
	for name, c := range map[string]struct {
		change func(*Expect)
		want   error
	}{
		"support":  {func(e *Expect) { e.Support++ }, ErrNotThis},
		"key":      {func(e *Expect) { e.KeySHA = strings.Repeat("0", 64) }, ErrNotThis},
		"session":  {func(e *Expect) { e.Session[0]++ }, ErrNotThis},
		"nonce":    {func(e *Expect) { e.Nonce[0]++ }, ErrNotThis},
		"box":      {func(e *Expect) { e.Box[0]++ }, ErrNotThis},
		"kind":     {func(e *Expect) { e.Kind = grant.Renew }, ErrKind},
		"too late": {func(e *Expect) { e.Now = at.Add(361 * time.Second) }, ErrExpired},
	} {
		e := f.expect(t, r, at)
		c.change(&e)
		if _, err := Verify(pub, r.wire(t), e); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	long := append([]byte(r.Text[:len(r.Text)-1]), []byte(strings.Repeat("0", MaxMessage)+"\n")...)
	if _, err := Verify(pub, append(long, make([]byte, 64)...), f.expect(t, r, at)); !errors.Is(err, ErrShape) {
		t.Errorf("a text over %d bytes: %v", MaxMessage, err)
	}
}

// Both ways: the managed grant in the app's fixture is a good one to a managed PC and refused here,
// and no support grant is one to a managed PC.
func TestNeitherSideTakesTheOthersGrant(t *testing.T) {
	f := load(t)
	pub := ed25519.PublicKey(unhex(t, f.GrantPublic))
	at := time.Now()
	seen := false
	for _, r := range f.Refused {
		if r.Why != "label" {
			continue
		}
		seen = true
		e := f.expect(t, r, at)
		if _, err := plsg.Verify(pub, r.wire(t), plsg.Expect{Tunnel: f.Support, KeySHA: e.KeySHA, Session: e.Session, Nonce: e.Nonce,
			Box: e.Box, Kind: grant.Start, IssuedAt: at, Now: at}); err != nil {
			t.Fatalf("the fixture's PLSG is not a good one, so refusing it proves nothing: %v", err)
		}
		if _, err := Verify(pub, r.wire(t), e); !errors.Is(err, ErrLabel) {
			t.Fatalf("a managed PC's grant: %v", err)
		}
	}
	if !seen {
		t.Fatal("no PLSG row in the fixture")
	}
	for _, r := range f.Accepted {
		e := f.expect(t, r, at)
		if _, err := plsg.Verify(pub, r.wire(t), plsg.Expect{Tunnel: f.Support, KeySHA: e.KeySHA, Session: e.Session, Nonce: e.Nonce,
			Box: e.Box, Kind: e.Kind, IssuedAt: at, Now: at}); err == nil {
			t.Fatalf("plsg took the support grant %q", r.Name)
		}
	}
}

// signing-labels.json: the labels both parsers go by are on the list, and none of the list is the
// beginning of another.
func TestSigningLabels(t *testing.T) {
	b, err := os.ReadFile("testdata/signing-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Labels []struct {
			Name  string
			First string `json:"first_bytes"`
			Hex   string
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	has := map[string]string{}
	for i, l := range f.Labels {
		if hex.EncodeToString([]byte(l.First)) != l.Hex {
			t.Errorf("%s: its text and its hex differ", l.Name)
		}
		has[l.Name] = l.First
		for j, m := range f.Labels {
			if i != j && strings.HasPrefix(m.First, l.First) {
				t.Errorf("%s is the beginning of %s", l.Name, m.Name)
			}
		}
	}
	if len(f.Labels) != 6 || has["grant_support"] != Label+"\n" || has["grant"] != plsg.V1+"\n" || has["grant_input"] != plsg.V2+"\n" {
		t.Fatalf("labels: %q", has)
	}
	for name, first := range has {
		if name != "grant_support" {
			if _, err := Parse([]byte(first + "x\n")); !errors.Is(err, ErrLabel) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}
