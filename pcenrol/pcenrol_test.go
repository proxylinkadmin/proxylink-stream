// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcenrol

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShapes(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Line(priv, 1, strings.Repeat("a", 64), "0.0.0-dev", Caps{}); err == nil {
		t.Fatal("a non-release version")
	}
	if _, err := Line(priv, 1, strings.Repeat("A", 64), "1.0.0", Caps{}); err == nil {
		t.Fatal("an uppercase nonce")
	}
	if _, err := Line(priv, 1, strings.Repeat("a", 64), "1.0.0", Caps{Capture: "DXGI"}); err == nil {
		t.Fatal("a caps word of another shape")
	}
	for _, s := range []string{"0", "01", "t1", "12345678901", "-1", ""} {
		if _, err := ParseTunnel(s); err == nil {
			t.Fatalf("tunnel %q", s)
		}
	}
	if n, err := ParseTunnel("4242"); err != nil || n != 4242 {
		t.Fatal("4242")
	}
	if string(Message(4242, "ab", "1.2.3")) != "PLSE1\ntunnel=4242\nnonce=ab\nversion=1.2.3\n" {
		t.Fatal("enrolMessage")
	}
}

func TestNonceFileIsDeleted(t *testing.T) {
	d := t.TempDir()
	for _, c := range []struct {
		body string
		ok   bool
	}{{strings.Repeat("ab", 32), true}, {strings.Repeat("ab", 32) + "\r\n", true},
		{"\ufeff" + strings.Repeat("ab", 32), false}, {strings.Repeat("ab", 31), false}} {
		p := filepath.Join(d, "enrol.nonce")
		_ = os.WriteFile(p, []byte(c.body), 0o600)
		_, err := ReadNonceFile(p)
		if (err == nil) != c.ok {
			t.Fatalf("%q: %v", c.body, err)
		}
		if _, err := os.Stat(p); err == nil {
			t.Fatal("the token file was not deleted")
		}
	}
}
