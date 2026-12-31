// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

// The service and a real worker together, over the real pipe protocol, against a stand-in for our
// server: everything but Windows, the screen and the real server.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/synth"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

type liveHost struct {
	*fakeHost
	t       *testing.T
	addr    string
	notices chan [2]string
	ended   atomic.Int32
	pubBin  chan []byte
	t0      time.Time
	screen  *heldKeys // nil: a worker that cannot type
	clip    *pcClip   // nil: no clipboard on this PC
	server  atomic.Pointer[svcpipe.Server]
	sent    atomic.Int64 // media packets the worker sent
}

// counted counts what is sent.
type counted struct {
	net.Conn
	n *atomic.Int64
}

func (c counted) Write(b []byte) (int, error) { c.n.Add(1); return c.Conn.Write(b) }

func (h *liveHost) Now() (time.Time, time.Duration) { return time.Now(), time.Since(h.t0) }
func (h *liveHost) WritePub(b []byte) error         { h.pubBin <- b; return nil }
func (h *liveHost) Platform(sid uint32, pin svcpipe.Pin, lang string, personEnd, noticeLost func(), _ func(string, ...any)) svcpipe.Platform {
	return livePlatform{fakePlatform: h.fakeHost.Platform(sid, pin, lang, personEnd, noticeLost, nil).(fakePlatform), h: h}
}

type livePlatform struct {
	fakePlatform
	h *liveHost
}

func (p livePlatform) ShowNotice(en, el, _ string) (string, error) {
	p.h.notices <- [2]string{en, el}
	return "shown", nil
}
func (p livePlatform) EndNotice()   { p.h.ended.Add(1) }
func (p livePlatform) NudgeNotice() {}
func (p livePlatform) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if p.h.clip == nil {
		return nil, nil, nil, errors.New("no clipboard here")
	}
	return p.h.clip.start()
}
func (p livePlatform) SASPolicy() string { return "services" }

type liveWorker struct {
	cancel context.CancelFunc
	done   chan uint32
	screen *heldKeys
}

func (w liveWorker) Done() <-chan uint32 { return w.done }
func (w liveWorker) Kill() {
	if w.screen != nil {
		w.screen.killed.Store(true) // before anything of the worker can still run: Windows would have ended it
	}
	w.cancel()
}

func (h *liveHost) StartWorker(sid uint32, srv *svcpipe.Server, files *xfer.Service, logf func(string, ...any)) (Worker, error) {
	h.do("worker")
	h.mu.Lock()
	h.piped = append(h.piped, files)
	h.mu.Unlock()
	var filesPipe *xfer.Client
	var filesEnd io.Closer
	if files != nil {
		toW, fromS := io.Pipe()
		toS, fromW := io.Pipe()
		go func() { _ = files.Serve(toS, fromS); fromS.Close() }()
		filesPipe, filesEnd = xfer.NewClient(toW, fromW), fromW
	}
	toW, fromS := io.Pipe()
	toS, fromW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	h.server.Store(srv)
	go srv.Serve(toS, fromS)
	done := make(chan uint32, 1)
	go func() {
		defer func() {
			fromW.Close()
			toW.Close()
			if filesEnd != nil {
				filesEnd.Close()
			}
			done <- 0
		}()
		cl := svcpipe.NewClient(toW, fromW)
		id, err := cl.SupportIdentity()
		if err != nil {
			h.t.Error(err)
			return
		}
		ready := pcready.New(pcready.Checks{Service: cl.Health, Console: func() error { return nil }, Encoder: func() error { return nil }})
		ready.Refresh()
		c := streamer.Config{FPS: 30, Logf: logf, Ready: ready, OnHung: func(string) {},
			Dial: func(ctx context.Context, addr string) (net.Conn, error) {
				if addr != "10.100.0.1:47901" {
					h.t.Errorf("it dials %s", addr)
				}
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", h.addr)
			},
			DialUDP: func(netip.AddrPort) (net.Conn, error) {
				c, err := net.Dial("udp4", "127.0.0.1:9")
				return counted{c, &h.sent}, err
			},
			NewSource: func() (streamer.FrameSource, error) { return synth.NewSource(320, 180, 30, "idle"), nil },
			NewEncoder: func(_ byte, c media.EncoderConfig) (media.Encoder, error) {
				return synth.NewFakeEncoder(media.H264, c), nil
			}}
		if filesPipe != nil { // as cmd/streamer does
			c.Files, c.FilesDesktop = filesPipe, func() string { return "Default" }
		}
		if h.screen != nil {
			c.NewInjector = func() (input.Injector, error) { return h.screen, nil }
		}
		if h.clip != nil {
			c.ClipSeq = h.clip.seq.Load // as cmd/streamer does
		}
		TuneWorker(&c, cl, id, h.Console)
		c.Support.Redial = func() time.Duration { return 50 * time.Millisecond }
		if id.Pin == svcpipe.PinPerson { // Windows is not here to be asked who is at the screen
			c.Support.Shown = func() bool { who, _, _ := h.SignIn(id.Session); return who == capture.SignIn(id.SignIn) }
		}
		a, err := streamer.New(c)
		if err != nil {
			h.t.Error(err)
			return
		}
		go func() { // as cmd/streamer does
			select {
			case <-ctx.Done():
			case <-cl.Leave():
				a.Leave(winsvc.LeaveWait)
				cancel()
			}
		}()
		_ = a.Run(ctx)
	}()
	return liveWorker{cancel, done, h.screen}, nil
}

// admitted is our server's list of keys: empty until pub.bin was handed in.
type admitted struct {
	mu  sync.Mutex
	pub ed25519.PublicKey
}

func (k *admitted) Key(d string, _ netip.Addr) (ed25519.PublicKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pub, d == "s157" && k.pub != nil
}
func (*admitted) PendingToken(string, netip.Addr) ([32]byte, bool)   { return [32]byte{}, false }
func (*admitted) Commit(string, netip.Addr, ed25519.PublicKey) error { return errors.New("no") }

// together is the service with its worker, connected and let in.
type together struct {
	t    *testing.T
	h    *liveHost
	stop chan struct{}
	code chan uint32
	pub  []byte
	srv  *pcctl.Conn
	fls  chan *pcctl.Conn // the PC's files connections
	gkey ed25519.PrivateKey
	sess [16]byte
	key  []byte // the session's input key

	named string // the rights line of the next grants; "" = plss.Rights
}

func newTogether(t *testing.T, screen *heldKeys, change func(*fakeHost)) *together {
	t.Helper()
	relayPub, relayKey, _ := ed25519.GenerateKey(rand.Reader)
	grantPub, grantKey, _ := ed25519.GenerateKey(rand.Reader)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	keys := &admitted{}
	conns, fls := make(chan *pcctl.Conn, 4), make(chan *pcctl.Conn, 4)
	var turned atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if a, err := pcctl.Accept(c, relayKey, keys); err == nil && a.Conn != nil {
				if a.Files {
					fls <- a.Conn
				} else {
					conns <- a.Conn
				}
			} else {
				turned.Add(1)
				c.Close()
			}
		}
	}()

	h := &liveHost{fakeHost: newHost(), t: t, addr: ln.Addr().String(), notices: make(chan [2]string, 4), pubBin: make(chan []byte, 1), t0: time.Now(), screen: screen}
	h.config = strings.Replace(strings.Replace(h.config, hexA, hex.EncodeToString(relayPub), 1), hexB, hex.EncodeToString(grantPub), 1)
	if change != nil {
		change(h.fakeHost)
	}
	if strings.Contains(h.config, `"clipboard":true`) || screen != nil {
		h.clip = &pcClip{}
	}
	r := &together{t: t, h: h, stop: make(chan struct{}), code: make(chan uint32, 1), fls: fls, gkey: grantKey, key: bytes.Repeat([]byte{9}, 32)}
	go func() { r.code <- Run(h, r.stop, nil) }()

	r.pub = <-h.pubBin
	for turned.Load() < 2 { // not admitted yet: it dials again and again
		time.Sleep(10 * time.Millisecond)
	}
	keys.mu.Lock()
	keys.pub = r.pub[21:]
	keys.mu.Unlock()
	r.srv = <-conns
	return r
}

func (r *together) next(want byte) []byte {
	r.t.Helper()
	for {
		r.srv.SetDeadAfter(8 * time.Second)
		typ, p, err := r.srv.Read()
		if err != nil {
			r.t.Fatalf("waiting for %q: %v", want, err)
		}
		if typ == want {
			return p
		}
	}
}

func (r *together) ask(typ byte, body []byte, kind string) {
	r.t.Helper()
	if err := r.srv.Write(typ, body); err != nil {
		r.t.Fatal(err)
	}
	n := r.next(pcctl.TypeNonce)
	m := map[string]string{"support": "157", "key": plsg.KeySHA(ed25519.PublicKey(r.pub[21:])), "session": plsg.UUID(r.sess), "rights": r.rights(),
		"valid": "60", "nonce": hex.EncodeToString(n[16:48]), "who": "Μαρία", "team": "Example IT", "kind": kind,
		"box": hex.EncodeToString(n[48:80]), "sbox": "", "sealed": ""}
	if kind == "start" {
		sb, sl, err := inputkey.Seal([32]byte(n[48:80]), r.sess, r.key)
		if err != nil {
			r.t.Fatal(err)
		}
		m["sbox"], m["sealed"] = hex.EncodeToString(sb[:]), hex.EncodeToString(sl[:])
	}
	msg := plss.Message(m)
	if err := r.srv.Write(pcctl.TypeGrant, append(msg, ed25519.Sign(r.gkey, msg)...)); err != nil {
		r.t.Fatal(err)
	}
}

// rights: what our server signs next.
func (r *together) rights() string {
	if r.named != "" {
		return r.named
	}
	return plss.Rights
}

// window: a technician's window opens.
func (r *together) window() {
	r.t.Helper()
	rand.Read(r.sess[:])
	r.sess[6], r.sess[8] = r.sess[6]&0x0f|0x40, r.sess[8]&0x3f|0x80
	r.ask(pcctl.TypeStart, pcctl.Start{Session: r.sess, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}.Marshal(), "start")
	r.next(pcctl.TypeHello)
	_ = r.srv.Write(pcctl.TypeGo, nil)
}

// press: the person at the PC presses End session.
func (r *together) press() {
	r.h.mu.Lock()
	press := r.h.person
	r.h.mu.Unlock()
	press()
}

func TestServiceAndWorkerTogether(t *testing.T) {
	r := newTogether(t, nil, nil)
	h, code, srv, pub := r.h, r.code, r.srv, r.pub
	r.window()
	if n := <-h.notices; n[0] != "Μαρία from Example IT can see and control this PC, also permission prompts and the sign-in screen. "+
		"Locking the PC does not end this. Press End session." {
		t.Fatalf("the notice says %q", n[0])
	}
	r.ask(pcctl.TypeRenew, nil, "renew")
	time.Sleep(300 * time.Millisecond)
	select {
	case c := <-code:
		t.Fatalf("ended with %d\n%s", c, h.log())
	default:
	}
	r.press()
	select {
	case c := <-code:
		if c != ExitPersonEnd {
			t.Fatalf("ended with %d\n%s", c, h.log())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("End session did not end it")
	}
	srv.SetDeadAfter(3 * time.Second)
	for {
		if _, _, err := srv.Read(); err != nil {
			break
		}
	}
	if s := h.log(); strings.Contains(s, "grant refused") || strings.Contains(s, hex.EncodeToString(pub[5:21])) {
		t.Fatalf("the log:\n%s", s)
	}
}
