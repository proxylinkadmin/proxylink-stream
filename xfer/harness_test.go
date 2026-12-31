// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// The whole files path in one process, every leg real except the browser and
// Windows: page (Go) -> Ingest -> a real pcctl FILES connection over loopback
// TCP (the mutual handshake, ChaCha20-Poly1305 frames) -> Worker -> files
// pipe -> Service (the gate) -> helper pipe -> ServeHelper over MemFS.

type reg struct{ pub ed25519.PublicKey }

func (r reg) Key(string, netip.Addr) (ed25519.PublicKey, bool)   { return r.pub, true }
func (r reg) PendingToken(string, netip.Addr) ([32]byte, bool)   { return [32]byte{}, false }
func (r reg) Commit(string, netip.Addr, ed25519.PublicKey) error { return errors.New("no") }

const device = "pc-test-1"

type rig struct {
	t        *testing.T
	gpub     ed25519.PublicKey
	gpriv    ed25519.PrivateKey
	auth     *AuthorityStandIn
	fs       *MemFS
	sid      [16]byte
	link     uint64
	inputKey []byte
	rights   grant.Rights
	live     bool
	liveMu   sync.Mutex
	listSeq  *ListSeq  // nil: the worker's own
	spent    *SpentIDs // nil: the worker's own
	desk     string
	deskMu   sync.Mutex

	svc     *Service
	worker  *Worker
	ingest  *Ingest
	page    *page
	pcConn  *pcctl.Conn
	srvConn *pcctl.Conn
	cancel  context.CancelFunc
	wdone   chan error

	// helperFn: what StartHelper runs (default: the real helper on fs)
	helperFn func(r io.Reader, w io.Writer)
	helperMu sync.Mutex
	// actorFn: what StartActor runs (default: ServeAction on fs); actorEnds:
	// how often one was ended, actorUser: whom the last one was started for
	actorFn     func(r io.Reader, w io.Writer)
	actorEnds   atomic.Int32
	actorUser   atomic.Value
	helperEnd   []func()
	bare        bool                                             // no ingest: the test is the (hostile) relay on srvConn
	upAck       func(at time.Time, rtt time.Duration, bytes int) // Ingest.UpAck
	ackStep     uint64                                           // Worker.ackStep: AckEvery = a PC of an older version
	held        func() bool                                      // Worker.Held
	shown       func() bool                                      // Worker.Shown
	whileLocked bool                                             // Worker.WhileLocked
}

func newRig(t *testing.T) *rig {
	t.Helper()
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	rg := &rig{t: t, gpub: gpub, gpriv: gpriv, auth: NewAuthority(gpriv), fs: NewMemFS(), link: 77,
		rights: grant.View | grant.Input | grant.Files, live: true, desk: "Default"}
	rand.Read(rg.sid[:])
	rg.inputKey = make([]byte, 32)
	rand.Read(rg.inputKey)
	fs := rg.fs
	fs.Volumes['C'] = &Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30}
	fs.Volumes['E'] = &Volume{FS: "FAT32", Free: 10 << 30, Total: 16 << 30}
	fs.Volumes['Z'] = &Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30, Remote: true}
	for _, d := range []string{`C:\Users\anna\Downloads`, `C:\Users\anna\Desktop`, `C:\Users\anna\Documents`,
		`C:\Users\anna\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
		`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`, `C:\Windows\System32`, `E:\`, `Z:\share`, `C:\Users\anna\Downloads\sub`} {
		fs.Mkdir(d)
	}
	fs.KnownF[KnownDownloads] = `C:\Users\anna\Downloads`
	fs.KnownF[KnownDesktop] = `C:\Users\anna\Desktop`
	fs.KnownF[KnownDocuments] = `C:\Users\anna\Documents`
	fs.StartF = []string{`C:\Users\anna\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
		`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`}
	fs.ReadOnly = []string{`C:\Windows`}
	rg.auth.OpenSession(rg.sid, SessRow{Device: device, Link: rg.link, User: "u1", Team: "t1", Rights: rg.rights})
	return rg
}

func (rg *rig) view() (SessionView, bool) {
	return SessionView{Session: rg.sid, Link: rg.link, Rights: rg.rights, Live: rg.isLive()}, true
}

func (rg *rig) isLive() bool     { rg.liveMu.Lock(); defer rg.liveMu.Unlock(); return rg.live }
func (rg *rig) setLive(v bool)   { rg.liveMu.Lock(); rg.live = v; rg.liveMu.Unlock() }
func (rg *rig) desktop() string  { rg.deskMu.Lock(); defer rg.deskMu.Unlock(); return rg.desk }
func (rg *rig) setDesk(d string) { rg.deskMu.Lock(); rg.desk = d; rg.deskMu.Unlock() }

func (rg *rig) startHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	fn := rg.helperFn
	if fn == nil {
		fn = func(r io.Reader, w io.Writer) { ServeHelper(r, w, rg.fs) }
	}
	go func() { fn(toR, fromW); fromW.Close() }()
	end := func() { toR.Close(); fromW.Close() }
	rg.helperMu.Lock()
	rg.helperEnd = append(rg.helperEnd, end)
	rg.helperMu.Unlock()
	return fromR, toW, end, nil
}

func (rg *rig) startActor(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	rg.actorUser.Store(user)
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	fn := rg.actorFn
	if fn == nil {
		fn = func(r io.Reader, w io.Writer) { ServeAction(r, w, rg.fs) }
	}
	go func() { fn(toR, fromW); fromW.Close() }()
	return fromR, toW, func() { rg.actorEnds.Add(1); toR.Close(); fromW.Close() }, nil
}

// start builds the service, the worker, the real files connection and
// ingest. between, when not nil, sits on the server side of the connection
// in place of ingest's plain use (a hostile relay).
func (rg *rig) start() {
	t := rg.t
	t.Helper()
	rg.svc = &Service{GrantPub: rg.gpub, Device: device, View: rg.view, StartHelper: rg.startHelper, StartActor: rg.startActor, HelperWait: 300 * time.Millisecond,
		SlowWait: time.Second}
	// worker <-> service files pipe
	w2sR, w2sW := io.Pipe()
	s2wR, s2wW := io.Pipe()
	go rg.svc.Serve(w2sR, s2wW)
	cl := NewClient(s2wR, w2sW)
	cl.Wait = 3 * time.Second
	cl.SlowWait = 4 * time.Second

	relayPub, relayPriv, _ := ed25519.GenerateKey(rand.Reader)
	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan pcctl.Accepted, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		a, err := pcctl.Accept(c, relayPriv, reg{devPub})
		if err != nil {
			c.Close()
			close(accepted)
			return
		}
		accepted <- a
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	pc, err := pcctl.ConnectFiles(c, device, devPriv, relayPub)
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	ln.Close()
	if a.Conn == nil || !a.Files || !pc.Files {
		t.Fatal("the files handshake did not give a files connection")
	}
	pc.SetDeadAfter(time.Minute)
	a.Conn.SetDeadAfter(time.Minute)
	rg.pcConn, rg.srvConn = pc, a.Conn

	rg.worker = &Worker{Conn: pc, Svc: cl, GrantPub: rg.gpub, Device: device, Link: rg.link, Session: rg.sid,
		Rights: rg.rights, InputKey: rg.inputKey, ListSeq: rg.listSeq, Spent: rg.spent, Live: rg.isLive, Desktop: rg.desktop, LockGrace: 600 * time.Millisecond, ackStep: rg.ackStep, Held: rg.held, Shown: rg.shown, WhileLocked: rg.whileLocked}
	ctx, cancel := context.WithCancel(context.Background())
	rg.cancel = cancel
	rg.wdone = make(chan error, 1)
	go func() { rg.wdone <- rg.worker.Run(ctx) }()
	rg.page = newPage()
	t.Cleanup(rg.stop)
	if rg.bare {
		return // a hostile relay drives rg.srvConn itself
	}
	rg.ingest = &Ingest{Conn: a.Conn, Session: rg.sid, Auth: rg.auth, Page: rg.page, UpAck: rg.upAck}
	if err := rg.ingest.Start(); err != nil {
		t.Fatal(err)
	}
	rg.ingest.SetRate(400_000_000)
}

func (rg *rig) stop() {
	rg.cancel()
	if rg.ingest != nil {
		rg.ingest.Close(false)
	}
	rg.srvConn.Close()
	rg.helperMu.Lock()
	for _, e := range rg.helperEnd {
		e()
	}
	rg.helperMu.Unlock()
}

// ---- the page ---------------------------------------------------------------

type ended struct {
	id   uint64
	r    Result
	size uint64
}

type page struct {
	mu      sync.Mutex
	acked   map[uint64]uint64
	paused  map[uint64]bool
	resume  map[uint64]uint64
	down    map[uint64]*bytes.Buffer
	ends    chan ended
	lists   map[uint64][]byte
	listRes map[uint64]Result
	listEnd chan uint64
	notify  chan struct{}
}

func newPage() *page {
	return &page{acked: map[uint64]uint64{}, paused: map[uint64]bool{}, resume: map[uint64]uint64{}, down: map[uint64]*bytes.Buffer{},
		ends: make(chan ended, 64), lists: map[uint64][]byte{}, listRes: map[uint64]Result{}, listEnd: make(chan uint64, 16), notify: make(chan struct{}, 1)}
}

func (p *page) poke() {
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func (p *page) Acked(id, off uint64) { p.mu.Lock(); p.acked[id] = off; p.mu.Unlock(); p.poke() }
func (p *page) Paused(id uint64, paused bool, off uint64) {
	p.mu.Lock()
	p.paused[id] = paused
	if !paused {
		p.resume[id] = off
	}
	p.mu.Unlock()
	p.poke()
}
func (p *page) Data(id, off uint64, b []byte) {
	p.mu.Lock()
	if p.down[id] == nil {
		p.down[id] = &bytes.Buffer{}
	}
	p.down[id].Write(b)
	p.mu.Unlock()
}
func (p *page) Ended(id uint64, r Result, size uint64) { p.ends <- ended{id, r, size}; p.poke() }
func (p *page) Listing(seq uint64, r Result, more bool, b []byte) {
	p.mu.Lock()
	p.lists[seq] = append(p.lists[seq], b...)
	p.listRes[seq] = r
	p.mu.Unlock()
	if !more {
		p.listEnd <- seq
	}
}

func (p *page) waitEnd(t *testing.T, id uint64, d time.Duration) ended {
	t.Helper()
	tm := time.After(d)
	for {
		select {
		case e := <-p.ends:
			if e.id == id || id == 0 {
				return e
			}
		case <-tm:
			t.Fatalf("transfer %d: no end within %s", id, d)
		}
	}
}

// upload: what the real page does: ask the app host, send start, send the
// file in DataMsg pieces within the window, follow pauses, hash as it reads,
// post the hash to the app host, send the commit. stopAt > 0: stop sending
// at that byte (a drop) and return.
type upOpts struct {
	folder, name string
	replace      bool
	resumeOf     uint64
	stopAt       int
	noCommit     bool
	base         string // a batch's target folder
}

func (rg *rig) upload(data []byte, o upOpts) (uint64, Result) {
	t := rg.t
	t.Helper()
	var ticket, why string
	var id uint64
	if o.resumeOf != 0 {
		ticket, id, why = rg.auth.Resume(rg.sid, "u1", o.resumeOf, uint64(len(data)))
	} else {
		ticket, id, why = rg.auth.RequestIn(rg.sid, "u1", Up, o.folder, o.name, uint64(len(data)), o.replace, o.base)
	}
	if why != "" {
		t.Fatalf("the app host refused: %s", why)
	}
	ctx := context.Background()
	rg.ingest.FromPage(ctx, append([]byte{PStart}, ticket...))
	// wait for the first ack (the PC opened the part) or an end
	off := uint64(0)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rg.page.mu.Lock()
		a, ok := rg.page.acked[id]
		rg.page.mu.Unlock()
		if ok {
			off = a
			break
		}
		select {
		case e := <-rg.page.ends:
			return id, e.r
		case <-rg.page.notify:
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("no first ack")
		}
	}
	for off < uint64(len(data)) {
		if o.stopAt > 0 && off >= uint64(o.stopAt) {
			return id, Aborted
		}
		rg.page.mu.Lock()
		paused, acked := rg.page.paused[id], rg.page.acked[id]
		if r, ok := rg.page.resume[id]; ok {
			off = r
			delete(rg.page.resume, id)
		}
		rg.page.mu.Unlock()
		if paused || off-acked >= Window {
			select {
			case e := <-rg.page.ends:
				if e.id == id {
					return id, e.r
				}
			case <-rg.page.notify:
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		n := uint64(DataMsg)
		if left := uint64(len(data)) - off; left < n {
			n = left
		}
		f := append([]byte{PData}, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), off)...)
		if err := rg.ingest.FromPage(ctx, append(f, data[off:off+n]...)); err != nil {
			return id, SessionEnded
		}
		off += n
	}
	if o.noCommit {
		return id, OK
	}
	sum := sha256.Sum256(data)
	cw, err := rg.auth.Commit(rg.sid, "u1", id, sum, uint64(len(data)))
	if err != nil {
		// The PC may have ended the transfer before the page asked for its
		// commit (a file removed on its first write): the app host then
		// refuses the commit because the row is no longer running, and the
		// end the page was sent is the answer. No end within a second: the
		// refusal itself is the failure.
		tm := time.After(time.Second)
		for {
			select {
			case e := <-rg.page.ends:
				if e.id == id {
					return id, e.r
				}
			case <-tm:
				t.Fatal(err)
			}
		}
	}
	rg.ingest.FromPage(ctx, append(append([]byte{PCommit}, binary.BigEndian.AppendUint64(nil, id)...), cw...))
	e := rg.page.waitEnd(t, id, 10*time.Second)
	return id, e.r
}

// mkdir: a make-folder (Dir 3) as the page asks it: a ticket, a start, the
// PC's one end.
func (rg *rig) mkdir(folder, name, base string) Result {
	t := rg.t
	t.Helper()
	ticket, id, why := rg.auth.RequestIn(rg.sid, "u1", MakeFolder, folder, name, 0, false, base)
	if why != "" {
		t.Fatalf("the app host refused: %s", why)
	}
	rg.ingest.FromPage(context.Background(), append([]byte{PStart}, ticket...))
	return rg.page.waitEnd(t, id, 10*time.Second).r
}

func (rg *rig) download(folder, name string, size uint64) (uint64, Result, []byte) {
	t := rg.t
	t.Helper()
	ticket, id, why := rg.auth.Request(rg.sid, "u1", Down, folder, name, size, false)
	if why != "" {
		t.Fatalf("the app host refused: %s", why)
	}
	rg.ingest.FromPage(context.Background(), append([]byte{PStart}, ticket...))
	e := rg.page.waitEnd(t, id, 15*time.Second)
	rg.page.mu.Lock()
	var b []byte
	if rg.page.down[id] != nil {
		b = rg.page.down[id].Bytes()
	}
	rg.page.mu.Unlock()
	return id, e.r, b
}

func (rg *rig) list(seq uint64, folder string, key []byte) (Result, []byte) {
	rg.t.Helper()
	f := append([]byte{PList}, binary.BigEndian.AppendUint64(nil, seq)...)
	f = appendStr(f, folder)
	f = append(f, ListTag(key, rg.sid, seq, folder)...)
	rg.ingest.FromPage(context.Background(), f)
	select {
	case s := <-rg.page.listEnd:
		rg.page.mu.Lock()
		defer rg.page.mu.Unlock()
		return rg.page.listRes[s], rg.page.lists[s]
	case <-time.After(5 * time.Second):
		rg.t.Fatal("no listing")
	}
	return 0, nil
}

func randBytes(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
