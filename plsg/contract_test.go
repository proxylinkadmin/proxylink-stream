// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package plsg

// The CONTRACT tests: test vectors made by the server's own code (testdata/*.json, copied from
// the server's test fixtures) must parse, verify and open here exactly as the server meant.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// session-ids.json: the pattern is byte for byte ours, every accepted id parses and formats back,
// every refused one is refused (and so a grant naming it is refused by Parse).
func TestSessionIDsFixture(t *testing.T) {
	var f struct {
		Pattern  string   `json:"pattern"`
		Accepted []string `json:"accepted"`
		Refused  []string `json:"refused"`
	}
	readJSON(t, "testdata/session-ids.json", &f)
	if f.Pattern != SessionRE.String() {
		t.Fatalf("the product's pattern %q is not ours %q", f.Pattern, SessionRE.String())
	}
	if len(f.Accepted) == 0 || len(f.Refused) == 0 {
		t.Fatal("empty fixture")
	}
	for _, s := range f.Accepted {
		b, ok := ParseSessionID(s)
		if !ok || UUID(b) != s {
			t.Fatalf("accepted %q: ok=%v back=%q", s, ok, UUID(b))
		}
	}
	for _, s := range f.Refused {
		if _, ok := ParseSessionID(s); ok {
			t.Fatalf("refused %q was accepted", s)
		}
		// and a grant naming it never parses
		msg := Message(Fields{Tunnel: 1, KeySHA: strings.Repeat("a", 64), Session: s, Link: 1, Rights: []string{"screen"}, Valid: 360, Who: "A"})
		if _, err := Parse(msg); err == nil {
			t.Fatalf("a grant with session %q parsed", s)
		}
	}
}

// input-keys.json: the seal the ProxyLink server makes opens with the PC's box key through OUR
// OpenKey, to exactly the input key; and the ingest half is package input's IngestKey.
func TestInputKeysFixture(t *testing.T) {
	var cases []struct {
		Session, InputKey, IngestKey, PCPrivate, PCBox, Sbox, Sealed string
	}
	b, err := os.ReadFile("testdata/input-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, r := range raw {
		cases = append(cases, struct{ Session, InputKey, IngestKey, PCPrivate, PCBox, Sbox, Sealed string }{
			r["session"], r["input_key"], r["ingest_key"], r["pc_private"], r["pc_box"], r["sbox"], r["sealed"]})
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		priv, err := ecdh.X25519().NewPrivateKey(mustHex(t, c.PCPrivate))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(priv.PublicKey().Bytes()) != c.PCBox {
			t.Fatalf("%s: pc_box is not pc_private's public half", c.Session)
		}
		sid, ok := ParseSessionID(c.Session)
		if !ok {
			t.Fatalf("session %q", c.Session)
		}
		g := Grant{Version: V2, Kind: grant.Start, Session: sid, Rights: grant.View | grant.Input, HasSealed: true}
		copy(g.SBox[:], mustHex(t, c.Sbox))
		copy(g.Sealed[:], mustHex(t, c.Sealed))
		k, err := OpenKey(g, priv)
		if err != nil || hex.EncodeToString(k) != c.InputKey {
			t.Fatalf("%s: opened %x, %v; want %s", c.Session, k, err, c.InputKey)
		}
		if hex.EncodeToString(input.IngestKey(k)) != c.IngestKey {
			t.Fatalf("%s: ingest key differs", c.Session)
		}
		// a seal opened with another box key does not open
		other, _ := ecdh.X25519().GenerateKey(rand.Reader)
		if _, err := OpenKey(g, other); err == nil {
			t.Fatalf("%s: opened with another box key", c.Session)
		}
	}
}

type phpFixture struct {
	GrantPub  string `json:"grant_pub"`
	DevicePub string `json:"device_pub"`
	KeySHA    string `json:"key_sha256"`
	PCBoxPriv string `json:"pc_box_private"`
	PCBox     string `json:"pc_box"`
	InputKey  string `json:"input_key"`
	Cases     []struct {
		Name    string            `json:"name"`
		Fields  map[string]string `json:"fields"`
		Message string            `json:"message"`
		Wire    string            `json:"wire_hex"`
	} `json:"cases"`
}

// testdata/plsg-php.json: grants made by the ProxyLink server (StreamGrant::message, sodium's
// signature, StreamInputKey::seal) verify here, open here, and our Message() makes the same bytes.
func TestPHPGrantsVerify(t *testing.T) {
	var f phpFixture
	readJSON(t, "testdata/plsg-php.json", &f)
	pub := ed25519.PublicKey(mustHex(t, f.GrantPub))
	dev := ed25519.PublicKey(mustHex(t, f.DevicePub))
	if KeySHA(dev) != f.KeySHA {
		t.Fatal("KeySHA is not the product's fingerprint")
	}
	box, err := ecdh.X25519().NewPrivateKey(mustHex(t, f.PCBoxPriv))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			wire := mustHex(t, c.Wire)
			sid, _ := ParseSessionID(c.Fields["session"])
			var n [32]byte
			copy(n[:], mustHex(t, c.Fields["nonce"]))
			e := Expect{Tunnel: 4242, KeySHA: KeySHA(dev), Session: sid, Nonce: n, Kind: grant.Start, IssuedAt: time.Now(), Now: time.Now()}
			copy(e.Box[:], box.PublicKey().Bytes())
			if c.Fields["kind"] == "renew" {
				e.Kind = grant.Renew
			}
			g, err := Verify(pub, wire, e)
			if err != nil {
				t.Fatalf("a grant made by the ProxyLink server is refused: %v", err)
			}
			if g.Who != c.Fields["who"] || g.Team != c.Fields["team"] || g.Link != 926 || g.Valid != 360*time.Second {
				t.Fatalf("read %+v", g)
			}
			if g.Expiry.Sub(e.IssuedAt) != 360*time.Second {
				t.Fatal("expiry is not issued + valid")
			}
			// our Message() is StreamGrant::message
			ff := Fields{Tunnel: 4242, KeySHA: c.Fields["key"], Session: c.Fields["session"], Link: 926, Rights: strings.Split(c.Fields["rights"], ","),
				Valid: 360, Nonce: n, Who: c.Fields["who"], Team: c.Fields["team"], Kind: c.Fields["kind"], Box: e.Box}
			if c.Fields["sbox"] != "" {
				var sb [32]byte
				copy(sb[:], mustHex(t, c.Fields["sbox"]))
				ff.SBox = &sb
				ff.Sealed = mustHex(t, c.Fields["sealed"])
			}
			if string(Message(ff)) != c.Message {
				t.Fatalf("Message():\n%q\nPHP:\n%q", Message(ff), c.Message)
			}
			switch c.Name {
			case "plsg2_start":
				k, err := OpenKey(g, box)
				if err != nil || hex.EncodeToString(k) != f.InputKey {
					t.Fatalf("input key: %x %v", k, err)
				}
				if !g.Rights.Has(grant.Input) {
					t.Fatal("input right not read")
				}
			case "plsg2_renew":
				if _, err := OpenKey(g, box); err == nil {
					t.Fatal("a renew opened a key")
				}
			default:
				if g.Rights != grant.View {
					t.Fatalf("rights %v", g.Rights)
				}
				if _, err := OpenKey(g, box); err == nil {
					t.Fatal("a PLSG1 grant opened a key")
				}
			}
		})
	}
}
