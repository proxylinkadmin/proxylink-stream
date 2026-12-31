// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// The PRODUCT's grant on the worker: a stand-in server on the PC's own control
// connection plays a hostile ingest that forwards exactly the grants a test chooses, signed with a
// test key in StreamGrant's PLSG text. What the real server does is tested on the server's side.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

type oneKey struct {
	dev string
	pub ed25519.PublicKey
}

func (k oneKey) Key(d string, _ netip.Addr) (ed25519.PublicKey, bool) { return k.pub, d == k.dev }
func (oneKey) PendingToken(string, netip.Addr) ([32]byte, bool)       { return [32]byte{}, false }
func (oneKey) Commit(string, netip.Addr, ed25519.PublicKey) error     { return errors.New("no") }

type prig struct {
	t       *testing.T
	srv     *pcctl.Conn
	gkey    ed25519.PrivateKey
	dev     ed25519.PrivateKey
	sources atomic.Int64
	agent   *streamer.Agent
	sess    [16]byte
	nonce   [32]byte
	box     [32]byte
	files   chan *pcctl.Conn // the files connections the PC opened
}

const tunnel = 4242

func newPrig(t *testing.T) *prig { return newPrigWith(t, nil) }

// newPrigWith: the rig with a change to the worker's config (a service, OnSession).
func newPrigWith(t *testing.T, change func(*streamer.Config)) *prig {
	return newPrigDev(t, streamer.ProductDeviceID(tunnel), change)
}

// newPrigDev: ... of a PC with another device id (support_test.go).
func newPrigDev(t *testing.T, device string, change func(*streamer.Config)) *prig {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	_, relayKey, _ := ed25519.GenerateKey(rand.Reader)
	_, gkey, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	r := &prig{t: t, gkey: gkey, dev: dev, files: make(chan *pcctl.Conn, 16)}
	conns := make(chan *pcctl.Conn, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a, err := pcctl.Accept(c, relayKey, oneKey{device, dev.Public().(ed25519.PublicKey)})
			if err == nil && a.Conn != nil && a.Files {
				r.files <- a.Conn
			} else if err == nil && a.Conn != nil {
				conns <- a.Conn
			}
		}
	}()
	cfg := streamer.Config{
		Server: netip.MustParseAddrPort(ln.Addr().String()), Device: device, Priv: dev,
		RelayPub: relayKey.Public().(ed25519.PublicKey), GrantPub: gkey.Public().(ed25519.PublicKey),
		Product: &streamer.Product{Tunnel: tunnel}, FPS: 30, BackoffMin: time.Hour, BackoffMax: time.Hour,
		NewSource: func() (streamer.FrameSource, error) {
			r.sources.Add(1)
			return synth.NewSource(320, 180, 30, "idle"), nil
		},
		NewEncoder: func(_ byte, c media.EncoderConfig) (media.Encoder, error) {
			return synth.NewFakeEncoder(media.H264, c), nil
		},
		OnHung: func(string) {},
		Logf:   quietAfter(t),
	}
	if change != nil {
		change(&cfg)
	}
	a, err := streamer.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.agent = a
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go a.Run(ctx)
	select {
	case r.srv = <-conns:
	case <-time.After(5 * time.Second):
		t.Fatal("the PC did not connect")
	}
	return r
}

// next: the next frame of a type in want (skipping keep-alives and stats).
func (r *prig) next(want ...byte) (byte, []byte) {
	r.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r.srv.SetDeadAfter(time.Until(deadline))
		typ, p, err := r.srv.Read()
		if err != nil {
			r.t.Fatalf("read: %v", err)
		}
		if bytes.IndexByte(want, typ) >= 0 {
			return typ, p
		}
	}
	r.t.Fatalf("no %q", want)
	return 0, nil
}

func (r *prig) start() {
	r.t.Helper()
	_, _ = rand.Read(r.sess[:])
	r.sess[6] = r.sess[6]&0x0f | 0x40
	r.sess[8] = r.sess[8]&0x3f | 0x80
	st := pcctl.Start{Session: r.sess, Link: 0, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}
	if err := r.srv.Write(pcctl.TypeStart, st.Marshal()); err != nil {
		r.t.Fatal(err)
	}
	r.nonceIn()
}

func (r *prig) nonceIn() {
	r.t.Helper()
	_, p := r.next(pcctl.TypeNonce)
	if len(p) != pcctl.NonceMsgLen || [16]byte(p[:16]) != r.sess {
		r.t.Fatalf("nonce message %x", p)
	}
	copy(r.nonce[:], p[16:48])
	copy(r.box[:], p[48:80])
}

func (r *prig) fields(rights ...string) plsg.Fields {
	return plsg.Fields{Tunnel: tunnel, KeySHA: plsg.KeySHA(r.dev.Public().(ed25519.PublicKey)), Session: plsg.UUID(r.sess), Link: 926,
		Rights: rights, Valid: 360, Nonce: r.nonce, Who: "Maria", Team: "Example MSP", Kind: "start", Box: r.box}
}

func (r *prig) withSeal(f plsg.Fields, box [32]byte) plsg.Fields {
	sb, sl, err := inputkey.Seal(box, r.sess, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		r.t.Fatal(err)
	}
	f.SBox, f.Sealed = &sb, sl[:]
	return f
}

func (r *prig) grant(f plsg.Fields) {
	r.t.Helper()
	if err := r.srv.Write(pcctl.TypeGrant, plsg.Sign(r.gkey, plsg.Message(f))); err != nil {
		r.t.Fatal(err)
	}
}

// refusedNothingCaptured: the PC answered Refused and no source was ever opened.
func (r *prig) refusedNothingCaptured(want string) {
	r.t.Helper()
	typ, p := r.next(pcctl.TypeRefused, pcctl.TypeHello)
	if typ != pcctl.TypeRefused {
		r.t.Fatal("the PC started a session")
	}
	if !strings.Contains(string(p), want) {
		r.t.Fatalf("refused with %q, want %q", p, want)
	}
	if r.sources.Load() != 0 {
		r.t.Fatal("a source was opened")
	}
}

func (r *prig) running() {
	r.t.Helper()
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
}

func (r *prig) stopped(want string) {
	r.t.Helper()
	_, p := r.next(pcctl.TypeStop)
	if !strings.Contains(string(p), want) {
		r.t.Fatalf("stop %q, want %q", p, want)
	}
}

func TestProductViewOnlyStartsAndRenews(t *testing.T) {
	r := newPrig(t)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	if r.sources.Load() != 1 {
		t.Fatal("no capture after a good grant")
	}
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	r.grant(r.fields("screen")) // PLSG1 renew: nonce binds it
	time.Sleep(300 * time.Millisecond)
	if r.agent.C.GrantRefused.Load() != 0 {
		t.Fatal("a good renew was refused")
	}
	// a renew naming other rights ends the session
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	f := r.fields("screen", "input")
	f.Kind = "renew"
	r.grant(f)
	r.stopped(grant.RightsChangedWord)
}

// The first grant of a session is a start.
func TestProductFirstGrantRenewRefused(t *testing.T) {
	r := newPrig(t)
	r.start()
	f := r.fields("screen", "input")
	f.Kind = "renew"
	r.grant(f)
	r.refusedNothingCaptured("wrong kind")
}

// 8 (b): one start per session: a second start (as a renew's answer) ends the session.
func TestProductSecondStartEndsTheSession(t *testing.T) {
	r := newPrig(t)
	r.start()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box))
	r.running()
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	r.grant(r.withSeal(r.fields("screen", "input"), r.box)) // kind=start again
	r.stopped("renew refused")
}

// 8 (a): a start grant whose box is not the PC's own box for this session: refused, no key, no capture.
func TestProductAnotherBoxRefused(t *testing.T) {
	r := newPrig(t)
	r.start()
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var ob [32]byte
	copy(ob[:], other.PublicKey().Bytes())
	f := r.withSeal(r.fields("screen", "input"), ob)
	f.Box = ob
	r.grant(f)
	r.refusedNothingCaptured("not for this")
}

func TestProductOtherDeviceAndForgedRefused(t *testing.T) {
	r := newPrig(t)
	r.start()
	f := r.fields("screen")
	f.KeySHA = strings.Repeat("0", 64)
	r.grant(f)
	r.refusedNothingCaptured("not for this")
	r.start()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_ = r.srv.Write(pcctl.TypeGrant, plsg.Sign(other, plsg.Message(r.fields("screen"))))
	r.refusedNothingCaptured("signature")
	// the older binary grant is not the product's: refused
	r.start()
	w, _, _ := grant.Issue(r.gkey, r.nonce, streamer.ProductDeviceID(tunnel), r.box, grant.Grant{Session: r.sess, Link: 0, Rights: grant.View,
		Expiry: time.Now().Add(time.Minute).Unix(), Kind: grant.Start, Name: "Test"})
	_ = r.srv.Write(pcctl.TypeGrant, w[:])
	r.refusedNothingCaptured("product's shape")
	r.start()
	f = r.fields("screen")
	f.Tunnel = tunnel + 1
	r.grant(f)
	r.refusedNothingCaptured("not for this")
	_ = hex.EncodeToString
}

// With no renew the PC stops capturing BY ITSELF when its grant runs out.
func TestProductGrantRunsOut(t *testing.T) {
	r := newPrig(t)
	r.start()
	f := r.fields("screen")
	f.Valid = 1
	r.grant(f)
	r.running()
	t0 := time.Now()
	r.stopped("grant ran out")
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("stopped after %s", d)
	}
}

// An expired grant: valid=1 arriving after its second has passed.
func TestProductExpiredRefused(t *testing.T) {
	r := newPrig(t)
	r.start()
	time.Sleep(1100 * time.Millisecond)
	f := r.fields("screen")
	f.Valid = 1
	r.grant(f)
	r.refusedNothingCaptured("expired")
}

// nonceSvc: a PC service that mints nonces (the svcpipe.Client's Nonce), and shows the notice.
type nonceSvc struct {
	noService
	mu    sync.Mutex
	next  [32]byte
	kinds []grant.Kind
	fail  bool
}

func (s *nonceSvc) Nonce(k grant.Kind) ([32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kinds = append(s.kinds, k)
	if s.fail {
		return [32]byte{}, errors.New("the pipe is gone")
	}
	s.next[0]++
	return s.next, nil
}

type noService struct{}

func (noService) SessionStart([32]byte, [32]byte, string, []byte) string { return "shown" }
func (noService) SessionEnd(bool)                                        {}
func (noService) Renew([32]byte, [32]byte, []byte) input.Result          { return input.Applied }
func (noService) Lock() input.Result                                     { return input.NotInThisBuild }
func (noService) SAS() input.Result                                      { return input.NotInThisBuild }
func (noService) SASPolicy() string                                      { return "unknown" }
func (noService) ClipPut([]uint16) input.Result                          { return input.NotInThisBuild }
func (noService) ClipFiles(byte, uint32, uint32) input.Result            { return input.NotInThisBuild }
func (noService) ClipGet() ([]uint16, uint32, input.Result)              { return nil, 0, input.NotInThisBuild }

// On a product PC the nonce sent to ingest is the SERVICE's, for a start and
// for a renew; a service that gives none refuses the start ("busy") and nothing is captured.
func TestProductNonceIsTheServices(t *testing.T) {
	svc := &nonceSvc{next: [32]byte{0x50}}
	r := newPrigWith(t, func(c *streamer.Config) { c.Service = svc })
	r.start()
	svc.mu.Lock()
	k1 := append([]grant.Kind(nil), svc.kinds...)
	svc.mu.Unlock()
	if r.nonce[0] != 0x51 || len(k1) != 1 || k1[0] != grant.Start {
		t.Fatalf("the start nonce is not the service's: %x %v", r.nonce[:2], k1)
	}
	r.grant(r.fields("screen"))
	r.running()
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.nonceIn()
	svc.mu.Lock()
	k2 := append([]grant.Kind(nil), svc.kinds...)
	svc.mu.Unlock()
	if r.nonce[0] != 0x52 || len(k2) != 2 || k2[1] != grant.Renew {
		t.Fatalf("the renew nonce is not the service's: %x %v", r.nonce[:2], k2)
	}
}

func TestProductNoServiceNonceRefuses(t *testing.T) {
	svc := &nonceSvc{fail: true}
	r := newPrigWith(t, func(c *streamer.Config) { c.Service = svc })
	st := pcctl.Start{Session: [16]byte{1, 2, 3, 4, 5, 6, 0x40, 8, 0x80}, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}
	if err := r.srv.Write(pcctl.TypeStart, st.Marshal()); err != nil {
		t.Fatal(err)
	}
	typ, p := r.next(pcctl.TypeRefused, pcctl.TypeNonce)
	if typ != pcctl.TypeRefused || !strings.Contains(string(p), "busy") {
		t.Fatalf("%q %q, want refused busy", typ, p)
	}
	if r.sources.Load() != 0 {
		t.Fatal("a source was opened")
	}
}

// A session whose "running" cannot be written is not started (the update
// job would read "none" and cut it); nothing is captured, and the PC takes the next start.
func TestProductSessionStateWriteFailsRefuses(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	r := newPrigWith(t, func(c *streamer.Config) {
		c.OnSession = func(on bool) error {
			if on && fail.Load() {
				return errors.New("sharing violation")
			}
			return nil
		}
	})
	r.start()
	r.grant(r.fields("screen"))
	r.refusedNothingCaptured("busy")
	fail.Store(false)
	r.start()
	r.grant(r.fields("screen"))
	r.running()
	if r.sources.Load() != 1 {
		t.Fatal("no capture after the state was written")
	}
}

// quietAfter: t.Logf until the test ended (the agent's goroutines log a session's end after a test
// that left it running returned; t.Logf then panics).
func quietAfter(t *testing.T) func(string, ...any) {
	var mu sync.Mutex
	over := false
	t.Cleanup(func() { mu.Lock(); over = true; mu.Unlock() })
	return func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !over {
			t.Logf(f, a...)
		}
	}
}
