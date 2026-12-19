// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// The real worker: a server that closes every connection DURING the
// handshake (a device it does not know) gets the quick dials up to RefusedAfter (10 by default;
// 3 here, so the test is short) and then the slow ones, with a
// log line that says so; a server that accepts and stays silent (a handshake that times out) is
// not filed as a refusal.
func TestAServerThatRefusesTheHandshakeGetsTheSlowRedial(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var dials []time.Time
	var lines []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			dials = append(dials, time.Now())
			mu.Unlock()
			buf := make([]byte, 16)
			_, _ = c.Read(buf) // the PC's first bytes, then: closed, as for an unknown device
			c.Close()
		}
	}()
	_, relayKey, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	a, err := streamer.New(streamer.Config{
		Server: netip.MustParseAddrPort(ln.Addr().String()), Device: streamer.ProductDeviceID(tunnel), Priv: dev,
		RelayPub: relayKey.Public().(ed25519.PublicKey), GrantPub: dev.Public().(ed25519.PublicKey),
		Product: &streamer.Product{Tunnel: tunnel}, FPS: 30,
		BackoffMin: 20 * time.Millisecond, BackoffMax: 80 * time.Millisecond,
		RefusedAfter: 3, EarlyMin: time.Second, EarlyMax: 2 * time.Second,
		OnHung: func(string) {},
		Logf: func(f string, x ...any) {
			mu.Lock()
			lines = append(lines, fmt.Sprintf(f, x...))
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	time.Sleep(2500 * time.Millisecond)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(lines, "\n")
	// 3 quick ones, then waits of 0.5-1 s, 1-2 s: at most 6 in 2.5 s (the quick schedule alone: 30 or more)
	if len(dials) < 3 || len(dials) > 6 {
		t.Fatalf("%d dials in 2.5 s to a server that closes during every handshake\n%s", len(dials), all)
	}
	if len(dials) > 3 {
		if gap := dials[3].Sub(dials[2]); gap < 450*time.Millisecond {
			t.Fatalf("the dial after the third refusal came %s later, want at least half of 1 s", gap)
		}
	}
	if !strings.Contains(all, "closed the connection during the handshake") || !strings.Contains(all, "slow redial") ||
		a.C.HandshakeRefused.Load() < 3 || a.C.EarlyCloses.Load() != 0 {
		t.Fatalf("refused %d, early %d:\n%s", a.C.HandshakeRefused.Load(), a.C.EarlyCloses.Load(), all)
	}
}

// ... and a server that accepts and says nothing (the handshake times out on the PC) is a failed
// handshake of the ordinary kind: never counted as a refusal.
func TestAHandshakeThatTimesOutIsNotARefusal(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // held open until the test ends
		}
	}()
	_, relayKey, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	a, err := streamer.New(streamer.Config{
		Server: netip.MustParseAddrPort(ln.Addr().String()), Device: streamer.ProductDeviceID(tunnel), Priv: dev,
		RelayPub: relayKey.Public().(ed25519.PublicKey), GrantPub: dev.Public().(ed25519.PublicKey),
		Product: &streamer.Product{Tunnel: tunnel}, FPS: 30,
		BackoffMin: 20 * time.Millisecond, BackoffMax: 80 * time.Millisecond,
		OnHung: func(string) {}, Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	deadline := time.Now().Add(15 * time.Second)
	for a.C.HandshakeFailed.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if f, r := a.C.HandshakeFailed.Load(), a.C.HandshakeRefused.Load(); f < 2 || r != 0 {
		t.Fatalf("handshakes failed %d, filed as refused %d", f, r)
	}
}
