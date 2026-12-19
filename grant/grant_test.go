// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T, r Rights) (ed25519.PublicKey, ed25519.PrivateKey, [NonceLen]byte, Grant) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	n, _ := NewNonce()
	g := Grant{Link: 926, Rights: r, Expiry: time.Now().Add(time.Minute).Unix(), Kind: Start, Name: "Νίκος Π."}
	_, _ = rand.Read(g.Session[:])
	return pub, priv, n, g
}

func TestAGoodGrantVerifiesAndOpensItsKey(t *testing.T) {
	pub, priv, n, g := setup(t, View|Input|ClipToPC)
	pk, box, _ := NewBox()
	w, key, err := Issue(priv, n, "pc-588", box, g)
	if err != nil || len(key) != KeyLen {
		t.Fatalf("issue: %v", err)
	}
	got, err := Verify(pub, n, "pc-588", box, w[:], Start, g.Session, g.Link, time.Now(), time.Minute)
	if err != nil || got.Rights != g.Rights || got.Name != g.Name || got.Link != g.Link {
		t.Fatalf("a good grant: %v %+v", err, got)
	}
	k2, err := OpenKey(got, pk)
	if err != nil || !bytes.Equal(k2, key) {
		t.Fatalf("the PC did not open the input key: %v", err)
	}
	// another PC key (ingest swapped the box on the way) opens nothing
	pk2, _, _ := NewBox()
	if _, err := OpenKey(got, pk2); !errors.Is(err, ErrKey) {
		t.Fatalf("another box key opened the input key: %v", err)
	}
}

func TestAViewOnlyGrantCarriesNoKey(t *testing.T) {
	pub, priv, n, g := setup(t, View)
	pk, box, _ := NewBox()
	w, key, err := Issue(priv, n, "pc-588", box, g)
	if err != nil || key != nil {
		t.Fatalf("view: %v, key %x", err, key)
	}
	got, err := Verify(pub, n, "pc-588", box, w[:], Start, g.Session, g.Link, time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKey(got, pk); !errors.Is(err, ErrKey) {
		t.Fatal("a view-only grant opened a key")
	}
}

// Ingest relays the PC's nonce message. If it puts its own box key there,
// the grant the ProxyLink server signs is over THAT key, and the PC refuses it: the swap
// costs the session, never the input key.
func TestASwappedBoxKeyFailsTheSignature(t *testing.T) {
	pub, priv, n, g := setup(t, View|Input)
	_, box, _ := NewBox()
	_, evil, _ := NewBox()
	w, _, _ := Issue(priv, n, "pc-588", evil, g)
	if _, err := Verify(pub, n, "pc-588", box, w[:], Start, g.Session, g.Link, time.Now(), time.Minute); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a grant over another box key: %v", err)
	}
}

// Every way a grant can be wrong is refused, each with its own reason.
func TestEveryWrongGrantIsRefused(t *testing.T) {
	pub, priv, n, g := setup(t, View|Input)
	_, box, _ := NewBox()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	w, _, _ := Issue(priv, n, "pc-588", box, g)
	v := func(wire []byte, nn [NonceLen]byte, dev string, k Kind, s [SessionLen]byte, l uint64) error {
		_, err := Verify(pub, nn, dev, box, wire, k, s, l, now, time.Minute)
		return err
	}
	n2, _ := NewNonce()
	if err := v(w[:], n2, "pc-588", Start, g.Session, g.Link); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replayed onto a new nonce: %v", err)
	}
	if err := v(w[:], n, "pc-589", Start, g.Session, g.Link); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("another device: %v", err)
	}
	if err := v(w[:], n, "pc-588", Start, g.Session, 927); !errors.Is(err, ErrNotThis) {
		t.Fatalf("wrong link: %v", err)
	}
	var s2 [SessionLen]byte
	if err := v(w[:], n, "pc-588", Start, s2, g.Link); !errors.Is(err, ErrNotThis) {
		t.Fatalf("wrong session: %v", err)
	}
	if err := v(w[:], n, "pc-588", Renew, g.Session, g.Link); !errors.Is(err, ErrKind) {
		t.Fatalf("a start used as a renew: %v", err)
	}
	wo, _, _ := Issue(other, n, "pc-588", box, g)
	if err := v(wo[:], n, "pc-588", Start, g.Session, g.Link); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("another key: %v", err)
	}
	// every single byte changed after signing is refused
	for i := 0; i < WireLen; i++ {
		bad := w
		bad[i] ^= 0x40
		if err := v(bad[:], n, "pc-588", Start, g.Session, g.Link); err == nil {
			t.Fatalf("byte %d changed after signing was accepted", i)
		}
	}
	ge := g
	ge.Expiry = now.Add(-5 * time.Minute).Unix()
	we, _, _ := Issue(priv, n, "pc-588", box, ge)
	if err := v(we[:], n, "pc-588", Start, g.Session, g.Link); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if err := v(w[:WireLen-1], n, "pc-588", Start, g.Session, g.Link); err == nil {
		t.Fatal("a short grant")
	}
	for _, r := range []Rights{0, Input, 16, View | 32} {
		gr := g
		gr.Rights = r
		if _, _, err := Issue(priv, n, "pc-588", box, gr); !errors.Is(err, ErrRights) {
			t.Fatalf("rights %d issued: %v", r, err)
		}
	}
}

func TestNames(t *testing.T) {
	good := []string{"Filippos", "Νίκος Π.", "Anne-Marie O'Neil", "Tech 2", "Example & Co", "Ζωή"}
	bad := []string{"", " lead", "trail ", "two  spaces", "a‮b", "zero​width", "tab\tx", "line\nx",
		"<script>", "x;y", "emoji 😀", string([]byte{0xff, 0xfe}), "0123456789012345678901234567890123456789X"}
	for _, s := range good {
		if !ValidName(s) {
			t.Errorf("refused %q", s)
		}
	}
	for _, s := range bad {
		if ValidName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	_, priv, n, g := setup(t, View)
	_, box, _ := NewBox()
	g.Name = "a‮b"
	if _, _, err := Issue(priv, n, "pc-588", box, g); !errors.Is(err, ErrName) {
		t.Fatalf("issued with a bad name: %v", err)
	}
}

func TestRenewCarriesNothing(t *testing.T) {
	pub, priv, n, g := setup(t, View|Input)
	_, box, _ := NewBox()
	r := Grant{Session: g.Session, Link: g.Link, Rights: View | Input | ClipFromPC, Expiry: g.Expiry + 300, Kind: Renew}
	w, key, err := Issue(priv, n, "pc-588", box, r)
	if err != nil || key != nil {
		t.Fatalf("renew issue: %v %x", err, key)
	}
	got, err := Verify(pub, n, "pc-588", box, w[:], Renew, g.Session, g.Link, time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// A renew that names another right (here one MORE) ends the session
	if err := RenewKeeps(g.Rights, got.Rights); !errors.Is(err, ErrRightsChanged) {
		t.Fatalf("a renew that adds a right: %v", err)
	}
	if rr, ok := RightsOf(w[:]); !ok || rr != got.Rights {
		t.Fatalf("RightsOf %s %v", rr, ok)
	}
	r.Name = "x"
	if _, _, err := Issue(priv, n, "pc-588", box, r); !errors.Is(err, ErrKind) {
		t.Fatal("a renew with a name")
	}
}

// The one rule. Any difference ends the session, fewer rights
// as well as more; the same rights keep it.
func TestRenewKeepsOnlyTheSameRights(t *testing.T) {
	all := []Rights{View, View | Input, View | ClipToPC, View | ClipFromPC, View | Input | ClipToPC | ClipFromPC, View | Input | ClipFromPC}
	for _, a := range all {
		for _, b := range all {
			err := RenewKeeps(a, b)
			if (a == b) != (err == nil) {
				t.Errorf("start %s, renew %s: %v", a, b, err)
			}
			if err != nil && !strings.HasPrefix(err.Error(), RightsChangedWord) {
				t.Errorf("the reason does not start with %q: %v", RightsChangedWord, err)
			}
		}
	}
	if _, ok := RightsOf(make([]byte, 10)); ok {
		t.Fatal("RightsOf read a short wire")
	}
}
