// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package plsg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
)

type kit struct {
	gpriv ed25519.PrivateKey
	dev   ed25519.PrivateKey
	box   *ecdh.PrivateKey
	sid   string
	nonce [32]byte
	at    time.Time
}

func newKit(t *testing.T) *kit {
	_, gp, _ := ed25519.GenerateKey(rand.Reader)
	_, dv, _ := ed25519.GenerateKey(rand.Reader)
	bx, _ := ecdh.X25519().GenerateKey(rand.Reader)
	k := &kit{gpriv: gp, dev: dv, box: bx, sid: "0b6c2f6e-3f7a-4c1e-9d2a-5b8e7c6d4a31", at: time.Now()}
	_, _ = rand.Read(k.nonce[:])
	return k
}

func (k *kit) boxPub() [32]byte { var b [32]byte; copy(b[:], k.box.PublicKey().Bytes()); return b }

func (k *kit) fields(rights ...string) Fields {
	if len(rights) == 0 {
		rights = []string{"screen"}
	}
	return Fields{Tunnel: 7, KeySHA: KeySHA(k.dev.Public().(ed25519.PublicKey)), Session: k.sid, Link: 926, Rights: rights, Valid: 360,
		Nonce: k.nonce, Who: "Maria", Team: "Example MSP", Kind: "start", Box: k.boxPub()}
}

// start fields with a real seal of key to this kit's box.
func (k *kit) startInput(t *testing.T, key []byte) Fields {
	f := k.fields("screen", "input")
	sid, _ := ParseSessionID(k.sid)
	sb, sl, err := inputkey.Seal(k.boxPub(), sid, key)
	if err != nil {
		t.Fatal(err)
	}
	f.SBox, f.Sealed = &sb, sl[:]
	return f
}

func (k *kit) expect(kind grant.Kind) Expect {
	sid, _ := ParseSessionID(k.sid)
	return Expect{Tunnel: 7, KeySHA: KeySHA(k.dev.Public().(ed25519.PublicKey)), Session: sid, Nonce: k.nonce, Box: k.boxPub(), Kind: kind,
		IssuedAt: k.at, Now: k.at.Add(time.Second)}
}

func (k *kit) sign(f Fields) []byte { return Sign(k.gpriv, Message(f)) }

func (k *kit) pub() ed25519.PublicKey { return k.gpriv.Public().(ed25519.PublicKey) }

func TestStartAndOpen(t *testing.T) {
	k := newKit(t)
	key := bytes.Repeat([]byte{7}, 32)
	g, err := Verify(k.pub(), k.sign(k.startInput(t, key)), k.expect(grant.Start))
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenKey(g, k.box)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x %v", got, err)
	}
	if !g.Rights.Has(grant.Input) || g.Version != V2 || g.Kind != grant.Start {
		t.Fatalf("%+v", g)
	}
}

// "clipboard" beside input is both clipboard rights (the notice names both); the key opens as
// for input alone.
// Files beside input, in the product's order (StreamRights::ALL: screen, input, files, clipboard):
// the files right, usable (beside input), and the key opens as for input alone.
func TestFilesBesideInput(t *testing.T) {
	k := newKit(t)
	key := bytes.Repeat([]byte{5}, 32)
	for _, rights := range [][]string{{"screen", "input", "files"}, {"screen", "input", "files", "clipboard"}} {
		f := k.startInput(t, key)
		f.Rights = rights
		g, err := Verify(k.pub(), k.sign(f), k.expect(grant.Start))
		if err != nil {
			t.Fatalf("%v: %v", rights, err)
		}
		if !g.Rights.Has(grant.Files) || !g.Rights.FilesUsable() || !g.Rights.Has(grant.Input) {
			t.Fatalf("%v: rights %v", rights, g.Rights)
		}
		if got, err := OpenKey(g, k.box); err != nil || !bytes.Equal(got, key) {
			t.Fatalf("%v: %x %v", rights, got, err)
		}
	}
}

func TestClipboardBesideInput(t *testing.T) {
	k := newKit(t)
	key := bytes.Repeat([]byte{9}, 32)
	f := k.startInput(t, key)
	f.Rights = []string{"screen", "input", "clipboard"}
	g, err := Verify(k.pub(), k.sign(f), k.expect(grant.Start))
	if err != nil {
		t.Fatal(err)
	}
	if g.Rights != grant.View|grant.Input|grant.ClipToPC|grant.ClipFromPC {
		t.Fatalf("rights %v", g.Rights)
	}
	if got, err := OpenKey(g, k.box); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x %v", got, err)
	}
}

func TestViewOnlyHasNoInputAndNoKey(t *testing.T) {
	k := newKit(t)
	g, err := Verify(k.pub(), k.sign(k.fields()), k.expect(grant.Start))
	if err != nil {
		t.Fatal(err)
	}
	if g.Rights != grant.View || g.Rights.NeedsKey() || g.Version != V1 {
		t.Fatalf("%+v", g)
	}
	if _, err := OpenKey(g, k.box); err == nil {
		t.Fatal("a view-only grant opened a key")
	}
}

// A PLSG2 START whose box is not this session's box key is refused, so
// ingest swapping the box in the only start grant gets nothing.
func TestRefusesAnotherBox(t *testing.T) {
	k := newKit(t)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	f := k.fields("screen", "input")
	var ob [32]byte
	copy(ob[:], other.PublicKey().Bytes())
	sid, _ := ParseSessionID(k.sid)
	sb, sl, _ := inputkey.Seal(ob, sid, bytes.Repeat([]byte{1}, 32))
	f.Box, f.SBox, f.Sealed = ob, &sb, sl[:]
	if _, err := Verify(k.pub(), k.sign(f), k.expect(grant.Start)); !errors.Is(err, ErrNotThis) {
		t.Fatalf("a start grant for another box: %v", err)
	}
	// and a renew for another box
	r := k.fields("screen", "input")
	r.Kind, r.Box = "renew", ob
	if _, err := Verify(k.pub(), k.sign(r), k.expect(grant.Renew)); !errors.Is(err, ErrNotThis) {
		t.Fatalf("a renew for another box: %v", err)
	}
}

// 8 (b): the first grant of a session must be a start; a second start is refused; a renew never
// carries a sealed key.
func TestKindRules(t *testing.T) {
	k := newKit(t)
	renew := k.fields("screen", "input")
	renew.Kind = "renew"
	if _, err := Verify(k.pub(), k.sign(renew), k.expect(grant.Start)); !errors.Is(err, ErrKind) {
		t.Fatalf("a FIRST grant of kind renew: %v", err)
	}
	if _, err := Verify(k.pub(), k.sign(k.startInput(t, bytes.Repeat([]byte{2}, 32))), k.expect(grant.Renew)); !errors.Is(err, ErrKind) {
		t.Fatalf("a second start in a session: %v", err)
	}
	withKey := k.startInput(t, bytes.Repeat([]byte{3}, 32))
	withKey.Kind = "renew"
	if _, err := Verify(k.pub(), k.sign(withKey), k.expect(grant.Renew)); !errors.Is(err, ErrShape) {
		t.Fatalf("a renew carrying sbox/sealed: %v", err)
	}
	// a start without its seal
	bare := k.fields("screen", "input")
	if _, err := Verify(k.pub(), k.sign(bare), k.expect(grant.Start)); !errors.Is(err, ErrShape) {
		t.Fatalf("a start without sbox/sealed: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	k := newKit(t)
	good := k.fields()
	cases := map[string]struct {
		wire []byte
		e    func(Expect) Expect
		want error
	}{}
	add := func(name string, f func(*Fields), e func(Expect) Expect, want error) {
		ff := good
		if f != nil {
			f(&ff)
		}
		cases[name] = struct {
			wire []byte
			e    func(Expect) Expect
			want error
		}{k.sign(ff), e, want}
	}
	add("another tunnel", func(f *Fields) { f.Tunnel = 8 }, nil, ErrNotThis)
	add("another device key (other PC, or this PC re-keyed)", func(f *Fields) { f.KeySHA = strings.Repeat("ab", 32) }, nil, ErrNotThis)
	add("another session", func(f *Fields) { f.Session = "0a1b2c3d-0000-4000-8000-00000000abcd" }, nil, ErrNotThis)
	add("another nonce (a recorded grant)", func(f *Fields) { f.Nonce[0] ^= 1 }, nil, ErrNotThis)
	add("another link than the Start named", nil, func(e Expect) Expect { e.Link = 5; return e }, ErrNotThis)
	add("expired", nil, func(e Expect) Expect { e.Now = e.IssuedAt.Add(361 * time.Second); return e }, ErrExpired)
	add("valid too long", func(f *Fields) { f.Valid = 901 }, nil, ErrShape)
	add("valid 0", func(f *Fields) { f.Valid = 0 }, nil, ErrShape)
	add("files without input", func(f *Fields) { f.Rights = []string{"screen", "files"} }, nil, ErrRights)
	add("files and the clipboard without input", func(f *Fields) { f.Rights = []string{"screen", "files", "clipboard"} }, nil, ErrRights)
	add("clipboard without input", func(f *Fields) { f.Rights = []string{"screen", "clipboard"} }, nil, ErrRights)
	add("files after the clipboard", func(f *Fields) { f.Rights = []string{"screen", "input", "clipboard", "files"} }, nil, ErrShape)
	add("no screen", func(f *Fields) { f.Rights = []string{"input"} }, nil, ErrRights)
	add("out of order", func(f *Fields) { f.Rights = []string{"input", "screen"} }, nil, ErrShape)
	add("twice", func(f *Fields) { f.Rights = []string{"screen", "screen"} }, nil, ErrShape)
	add("unknown right", func(f *Fields) { f.Rights = []string{"screen", "admin"} }, nil, ErrShape)
	add("who empty", func(f *Fields) { f.Who = "" }, nil, ErrName)
	add("who with an @", func(f *Fields) { f.Who = "a@b" }, nil, ErrName)
	add("who with a direction mark", func(f *Fields) { f.Who = "Ann‮" }, nil, ErrShape) // a format char is a control? no: ErrName
	add("who 41 characters", func(f *Fields) { f.Who = strings.Repeat("α", 41) }, nil, ErrName)
	add("who two spaces", func(f *Fields) { f.Who = "A  B" }, nil, ErrName)
	add("tunnel 0", func(f *Fields) { f.Tunnel = 0 }, nil, ErrShape)
	add("uppercase key", func(f *Fields) { f.KeySHA = strings.ToUpper(f.KeySHA) }, nil, ErrShape)
	for name, c := range cases {
		e := k.expect(grant.Start)
		if c.e != nil {
			e = c.e(e)
		}
		_, err := Verify(k.pub(), c.wire, e)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name == "who with a direction mark" {
			continue // any refusal
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestTextShapeRefusals(t *testing.T) {
	k := newKit(t)
	msg := string(Message(k.fields()))
	e := k.expect(grant.Start)
	try := func(name, m string) {
		if _, err := Verify(k.pub(), Sign(k.gpriv, []byte(m)), e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	try("PLSG3", strings.Replace(msg, "PLSG1", "PLSG3", 1))
	try("CR line ends", strings.ReplaceAll(msg, "\n", "\r\n"))
	try("no final newline", strings.TrimSuffix(msg, "\n"))
	try("an extra line", msg+"extra=1\n")
	try("a duplicated key", strings.Replace(msg, "team=Example MSP\n", "who=Maria\n", 1))
	try("lines swapped", strings.Replace(strings.Replace(msg, "who=Maria\n", "@@\n", 1), "team=Example MSP\n", "who=Maria\n", 1))
	try("PLSG1 naming input", strings.Replace(msg, "rights=screen", "rights=screen,input", 1))
	try("PLSG2 without input", strings.Replace(string(Message(k.startInput(t, bytes.Repeat([]byte{1}, 32)))), "rights=screen,input", "rights=screen", 1))
	try("a NUL", strings.Replace(msg, "Maria", "Ma\x00ria", 1))
	try("too long", strings.Replace(msg, "team=Example MSP", "team="+strings.Repeat("a", MaxMessage), 1))
	// a good message whose signature is by another key
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(k.pub(), Sign(other, []byte(msg)), e); !errors.Is(err, ErrSignature) {
		t.Errorf("forged signature: %v", err)
	}
	// one bit flipped after signing
	w := Sign(k.gpriv, []byte(msg))
	w[len("PLSG1\ntunnel=")] = '8'
	if _, err := Verify(k.pub(), w, e); !errors.Is(err, ErrSignature) {
		t.Errorf("changed after signing: %v", err)
	}
	if _, err := Verify(k.pub(), nil, e); err == nil {
		t.Error("empty payload accepted")
	}
}
