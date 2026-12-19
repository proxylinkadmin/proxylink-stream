// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// a tiny registry for these tests
type reg struct {
	mu   sync.Mutex
	addr netip.Addr
	pub  ed25519.PublicKey
	tok  *[32]byte
}

func (r *reg) Key(d string, from netip.Addr) (ed25519.PublicKey, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pub, d == "pc-588" && from == r.addr && r.pub != nil
}
func (r *reg) PendingToken(d string, from netip.Addr) ([32]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d != "pc-588" || from != r.addr || r.tok == nil || r.pub != nil {
		return [32]byte{}, false
	}
	return *r.tok, true
}
func (r *reg) Commit(d string, from netip.Addr, pub ed25519.PublicKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pub != nil || r.tok == nil {
		return errors.New("no")
	}
	r.pub, r.tok = pub, nil
	return nil
}

type server struct {
	ln    net.Listener
	key   ed25519.PrivateKey
	reg   *reg
	conns chan *Conn
	errs  chan error
}

func newServer(t *testing.T, r *reg) *server {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := &server{ln: ln, key: k, reg: r, conns: make(chan *Conn, 4), errs: make(chan error, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				a, err := Accept(c, k, r)
				if err != nil {
					s.errs <- err
					c.Close()
					return
				}
				if a.Conn != nil {
					s.conns <- a.Conn
				} else {
					c.Close()
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func dial(t *testing.T, s *server) net.Conn {
	c, err := net.Dial("tcp4", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func enrolled(t *testing.T) (*server, ed25519.PrivateKey, ed25519.PublicKey) {
	tok := make([]byte, TokenLen)
	_, _ = rand.Read(tok)
	h := TokenHash(tok)
	r := &reg{addr: netip.MustParseAddr("127.0.0.1"), tok: &h}
	s := newServer(t, r)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	rp, err := Enrol(dial(t, s), "pc-588", priv, tok)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if !rp.Equal(s.key.Public()) {
		t.Fatal("the pinned key is not the server's")
	}
	// the same token a second time: consumed
	if _, err := Enrol(dial(t, s), "pc-588", priv, tok); err == nil {
		t.Fatal("a token was used twice")
	}
	return s, priv, rp
}

func TestEnrolThenConnectAndTalk(t *testing.T) {
	s, priv, rp := enrolled(t)
	cc, err := Connect(dial(t, s), "pc-588", priv, rp)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	sc := <-s.conns
	if sc.Device != "pc-588" || sc.MediaSecret != cc.MediaSecret {
		t.Fatal("the two ends do not agree on the media secret")
	}
	if err := sc.Write(TypeRate, U32(2_500_000)); err != nil {
		t.Fatal(err)
	}
	typ, p, err := cc.Read()
	if v, _ := ParseU32(p); err != nil || typ != TypeRate || v != 2_500_000 {
		t.Fatalf("read: %q %v %v", typ, v, err)
	}
	st := Start{Link: 926, MediaPort: 17839, Codec: CodecVP8, MaxKbps: 4000}
	st.Session[3] = 7
	got, ok := ParseStart(st.Marshal())
	if !ok || got != st {
		t.Fatal("start round trip")
	}
}

// A second program on the PC, with a key of its own and the server's PUBLIC
// key, gets no connection: the server refuses its signature.
func TestAnImpostorKeyIsRefused(t *testing.T) {
	s, _, rp := enrolled(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Connect(dial(t, s), "pc-588", other, rp); err == nil {
		t.Fatal("an impostor key was accepted")
	}
	select {
	case <-s.conns:
		t.Fatal("the server handed out a connection")
	case err := <-s.errs:
		t.Logf("server: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("no refusal")
	}
	// and it cannot enrol a key of its own (the device is enrolled; any token)
	tok := make([]byte, TokenLen)
	_, _ = rand.Read(tok)
	if _, err := Enrol(dial(t, s), "pc-588", other, tok); err == nil {
		t.Fatal("an impostor enrolled")
	}
}

// The PC refuses a server that does not hold the key pinned at enrol.
func TestAServerWithAnotherKeyIsRefusedByThePC(t *testing.T) {
	s, priv, _ := enrolled(t)
	_, fake, _ := ed25519.GenerateKey(rand.Reader)
	_, err := Connect(dial(t, s), "pc-588", priv, fake.Public().(ed25519.PublicKey))
	if !errors.Is(err, ErrHandshake) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// From another address the enrolled key is worth nothing.
func TestTheKeyIsBoundToTheAddress(t *testing.T) {
	s, priv, rp := enrolled(t)
	s.reg.mu.Lock()
	s.reg.addr = netip.MustParseAddr("10.100.1.37")
	s.reg.mu.Unlock()
	if _, err := Connect(dial(t, s), "pc-588", priv, rp); err == nil {
		t.Fatal("accepted from an address the device is not bound to")
	}
}

// A frame changed on the way ends the connection.
func TestATamperedFrameEndsTheConnection(t *testing.T) {
	a, b := net.Pipe()
	k := make([]byte, 32)
	ca, _ := keys(k, k, false)
	cb, _ := keys(k, k, true)
	ca.c, cb.c = a, b
	go func() {
		// write a frame by hand with one bit flipped
		pt := []byte{TypeAlive}
		ct := ca.send.Seal(nil, nonce12(0), pt, nil)
		ct[len(ct)-1] ^= 1
		_, _ = a.Write(append([]byte{0, byte(len(ct))}, ct...))
	}()
	if _, _, err := cb.Read(); !errors.Is(err, ErrFrame) {
		t.Fatalf("a tampered frame: %v", err)
	}
}

func TestGarbageIsRefused(t *testing.T) {
	s, _, _ := enrolled(t)
	c := dial(t, s)
	junk := make([]byte, 300)
	_, _ = rand.Read(junk)
	_, _ = c.Write(junk)
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	var b [1]byte
	if n, _ := c.Read(b[:]); n != 0 {
		t.Fatal("garbage got an answer")
	}
}
