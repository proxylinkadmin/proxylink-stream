// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// A server that ends every connection right after the handshake (a status
// word it refuses; a newer connection of the same device key evicting this one). The worker must
// leave the quick redial and say so in its log.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

func TestAServerThatEndsEveryConnectionEarlyGetsTheSlowRedial(t *testing.T) {
	for _, closes := range []bool{true, false} {
		t.Run(fmt.Sprintf("the server closes=%v", closes), func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			_, relayKey, _ := ed25519.GenerateKey(rand.Reader)
			_, dev, _ := ed25519.GenerateKey(rand.Reader)
			var mu sync.Mutex
			var ups []time.Time
			var lines []string
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					a, err := pcctl.Accept(c, relayKey, oneKey{streamer.ProductDeviceID(tunnel), dev.Public().(ed25519.PublicKey)})
					if err != nil || a.Conn == nil {
						c.Close()
						continue
					}
					mu.Lock()
					ups = append(ups, time.Now())
					mu.Unlock()
					if closes {
						c.Close() // the server ends it
					} else {
						// the server stays: the PC's side loses the connection (lossy)
						go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
					}
				}
			}()
			cfg := streamer.Config{
				Server: netip.MustParseAddrPort(ln.Addr().String()), Device: streamer.ProductDeviceID(tunnel), Priv: dev,
				RelayPub: relayKey.Public().(ed25519.PublicKey), GrantPub: dev.Public().(ed25519.PublicKey),
				Product: &streamer.Product{Tunnel: tunnel}, FPS: 30,
				BackoffMin: 20 * time.Millisecond, BackoffMax: 80 * time.Millisecond,
				EarlyAfter: 3, EarlyMin: time.Second, EarlyMax: 2 * time.Second,
				OnHung: func(string) {},
				Logf: func(f string, a ...any) {
					mu.Lock()
					lines = append(lines, fmt.Sprintf(f, a...))
					mu.Unlock()
				},
			}
			if !closes {
				cfg.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
					if err != nil {
						return nil, err
					}
					return lossy{c, time.Now().Add(60 * time.Millisecond)}, nil
				}
			}
			a, err := streamer.New(cfg)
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
			said := strings.Contains(strings.Join(lines, "\n"), "the SERVER ended it")
			if closes {
				// 3 quick ones (within ~0.2 s), then waits of 0.5-1 s, 1-2 s: at most 6 in 2.5 s
				if len(ups) < 3 || len(ups) > 6 {
					t.Fatalf("%d connections in 2.5 s to a server that closes each at once (the quick schedule alone gives 30 or more)", len(ups))
				}
				if gap := ups[2].Sub(ups[0]); gap > time.Second {
					t.Fatalf("the first three took %s: the ordinary schedule should carry them", gap)
				}
				if len(ups) > 3 {
					if gap := ups[3].Sub(ups[2]); gap < 450*time.Millisecond {
						t.Fatalf("the dial after the third early close came %s later, want at least half of 1 s", gap)
					}
				}
				if !said || a.C.EarlyCloses.Load() < 3 {
					t.Fatalf("no line says the server ended it (early closes %d):\n%s", a.C.EarlyCloses.Load(), strings.Join(lines, "\n"))
				}
			} else {
				if len(ups) < 15 {
					t.Fatalf("only %d connections in 2.5 s: a LOST connection must keep the quick schedule\n%s", len(ups), strings.Join(lines, "\n"))
				}
				if said || a.C.EarlyCloses.Load() != 0 {
					t.Fatal("a lost connection was filed as ended by the server")
				}
			}
		})
	}
}

// lossy: a connection whose reads fail like a network that went away (a timeout, not a close by
// the peer) 60 ms after it was dialled: long enough for the handshake on loopback.
type lossy struct {
	net.Conn
	until time.Time
}

func (l lossy) SetReadDeadline(t time.Time) error {
	if t.IsZero() || t.After(l.until) {
		t = l.until
	}
	return l.Conn.SetReadDeadline(t)
}
