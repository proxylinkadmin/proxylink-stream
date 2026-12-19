// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package streamer is the platform-independent core of the PC side, shape B
// (the PC dials out). The streamer LISTENS ON NOTHING. It keeps one small control
// connection OUT to our server (package pcctl: its own device key, the
// server's key pinned at enrol) and waits. A session is:
//
//	server: start (session id, link id, media port)
//	PC:     32 fresh random bytes
//	server: a grant signed by the authorise step over them (package grant)
//	PC:     verifies the grant. ONLY NOW do the source, the encoder and the
//	        UDP socket exist (it captures nothing for a grant that fails)
//	PC:     hello (codec, size, its UDP port, its SSRC)
//	server: go
//	PC:     RTP in SRTP to the server's media port on the address it dialled,
//	        paced; the server sends NACK and PLI back in SRTCP and the rate
//	        to use over the control connection.
//
// The UDP socket is CONNECTED to that one server address and port: it sends
// nowhere else and the system hands up datagrams from nowhere else. SRTCP
// from anything but our server fails authentication and is dropped.
//
// INPUT: this package holds no Windows input call. Input messages go
// through ONE door, input.Applier (pcinput.go), which applies nothing that
// the browser did not make with the session's input key, under a grant that
// names the right. The calls that inject are package inject's, given here as
// Config.NewInjector by the input build only; the view-only build leaves it
// nil and applies nothing. No estimator runs on the PC: the
// rate is the server's.
package streamer

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"

	"github.com/proxylinkadmin/proxylink-stream/framelog"
	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pacer"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcleg"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

const (
	// StepTimeout: how long the PC waits for the grant after its nonce, and
	// the server for each answer.
	StepTimeout = 5 * time.Second
)

// FrameSource is the screen (capture + conversion) or the tests' generator.
type FrameSource interface {
	Name() string
	Size() (w, h int)
	Next(timeout time.Duration) (*media.Frame, error)
	Close() error
}

type Config struct {
	Server   netip.AddrPort // our control address (10.100.0.1:P over the VPN)
	Device   string
	Priv     ed25519.PrivateKey // the device key
	RelayPub ed25519.PublicKey  // pinned at enrol
	GrantPub ed25519.PublicKey  // the authorise step's key, from the install
	// GrantSkew: slack on the grant's expiry against this PC's clock
	// (DefaultGrantSkew when 0). The service uses the SAME value.
	GrantSkew time.Duration
	// Product: non-nil on a PC installed by the PRODUCT's install job. Every
	// grant is then the ProxyLink server's PLSG1/PLSG2 text (package plsg), checked against this tunnel and the
	// fingerprint of Priv's public half; validity is relative to the nonce (the PC's monotonic
	// clock), the session ENDS when it runs out, and the older binary grant is refused.
	// nil = the older relay protocol and its binary grant (package grant).
	Product *Product
	// OnSession (product): told true BEFORE a session starts capturing and false when it ended
	// (the install job's `status` says `session: none` only when none runs). An error on true
	// refuses the session ("busy"): a session `status` cannot see would be cut by the update job.
	// An error on false is logged: the file then says running, which only
	// makes the update job wait. nil = nothing.
	OnSession func(running bool) error
	// Ready (device signals, packages pcready and pcstatus): in product mode every keep-alive
	// carries its status word (ready, the quick worker ends in a row, the healthy mark), sent at once when it
	// changes and first thing on every new control connection. A session that ended with a
	// capture or encoder error takes `ready` back; one that sent frames without such an error
	// proves the encoder. nil, or not product = empty keep-alives as before: a PC that says
	// nothing is never ready at the server.
	Ready *pcready.Tracker

	FPS                        int
	StartBps, MinBps, MaxBps   int
	RefreshPeriod, KeyMaxBytes int
	PacerBurst                 int

	// Both are called only after a grant verified, on the session's locked thread.
	NewSource  func() (FrameSource, error)
	NewEncoder func(codecPref byte, c media.EncoderConfig) (media.Encoder, error)

	Dial    func(ctx context.Context, addr string) (net.Conn, error) // tests; default: TCP
	DialUDP func(raddr netip.AddrPort) (net.Conn, error)             // tests; default: connected UDP
	// The reconnect schedule (backoff.go). 0 = DefaultBackoffMin (2 s),
	// DefaultBackoffMax (15 s), DefaultStableAfter (10 s).
	BackoffMin  time.Duration
	BackoffMax  time.Duration
	StableAfter time.Duration
	// Early closes by the peer (backoff.go). 0 = DefaultEarlyWithin (60 s),
	// DefaultEarlyAfter (3 in a row), DefaultEarlyMin (1 min), DefaultEarlyMax (15 min).
	EarlyWithin time.Duration
	EarlyAfter  int
	EarlyMin    time.Duration
	EarlyMax    time.Duration
	// RefusedAfter: the handshake in a row that the peer closed from which the slow ceiling
	// applies (0 = DefaultRefusedAfter, 10; EarlyMin and EarlyMax are its ceiling too).
	RefusedAfter int
	Logf         func(string, ...any)
	// Frames: the per-frame diagnostic log (off by default; nil = nothing written).
	Frames *framelog.Log

	// HangAfter: once a session is told to end, its capture and
	// encoder must have let go within this time (default 10 s). If not, a
	// capture or encoder call is hung (a GPU driver that never returns from
	// ProcessInput), the session would never end, every later start would be
	// "busy" and the PC would never dial again. OnHung is called once with a
	// line saying so; the default logs it and ends the process with exit code
	// 3, and the service starts a fresh worker (with its backoff). Tests
	// set OnHung to record instead.
	HangAfter time.Duration
	// NoPictureAfter: a session whose source opened, was asked for
	// pictures for this long and gave none, without an error, is filed as a capture failure when
	// it ends (0 = DefaultNoPictureAfter). A new Desktop Duplication gives its first picture at
	// once, also of a still screen; a session that ends sooner is not judged.
	NoPictureAfter time.Duration
	OnHung         func(why string)

	// Input. NewInjector: nil in the view-only build. Service: the service's
	// pipe (notice, Ctrl+Alt+Del, clipboard); nil = none of them.
	// NoticeOptional: false (the default) = a session whose
	// notice could not be shown ENDS; "no_user" (nobody signed in) does not.
	NewInjector    func() (input.Injector, error)
	Service        PCService
	NoticeOptional bool
	// KeyField (package keyfield): asked before a key or text
	// message is injected, what the focused element is; the answer rides in that message's ack.
	// It must answer within its own limit (keyprobe.Probe: 20 ms) and NotKnown when unsure.
	// nil = no field bit on any ack (ingest then keeps no key code).
	KeyField FieldProbe
	// Files: the worker's client to the service's files gate (its own
	// pipe); nil = no files in this worker. A session whose verified grant
	// names files opens its files connection with it (files.go).
	// FilesDesktop: "Default" while the PC is in use (capture.FilesDesktopName on
	// Windows; nil = "Default", the tests). FilesLockGrace: how long a
	// transfer may stay paused on a locked PC (0 = 2 minutes).
	Files interface {
		Ask(byte, []byte) (xfer.Result, []byte)
	}
	FilesDesktop   func() string
	FilesLockGrace time.Duration
}

// Counters of the agent since start.
type Counters struct {
	Dials, Connected, HandshakeFailed, Starts, GrantRefused, Sessions, ProtocolErrors, Hung, RightsChanged, EarlyCloses, HandshakeRefused atomic.Uint64
	LastRefusal                                                                                                                           atomic.Value // string
}

// Stats of one session; sent to the server once a second as JSON.
type Stats struct {
	Encoder        string      `json:"encoder"`
	Capture        string      `json:"capture"`
	W              int         `json:"w"`
	H              int         `json:"h"`
	Frames         uint64      `json:"frames"`
	KeyFrames      uint64      `json:"key_frames"`
	EncodedBytes   uint64      `json:"encoded_bytes"`
	MaxKeyBytes    int         `json:"max_key_bytes"`
	SkippedBacklog uint64      `json:"skipped_backlog"`
	EncoderNil     uint64      `json:"encoder_gave_nothing"`
	Unchanged      uint64      `json:"source_unchanged"`
	NacksRx        uint64      `json:"nack_packets_asked"`
	RTXSent        uint64      `json:"rtx_sent"`
	RTXMiss        uint64      `json:"rtx_not_in_cache"`
	PLIRx          uint64      `json:"pli_received"`
	PLIActed       uint64      `json:"pli_acted_on"`
	TargetBps      int         `json:"target_bps"`
	RateMsgs       uint64      `json:"rate_messages"`
	EncodeMsAvg    float64     `json:"encode_ms_avg"`
	EncodeMsMax    float64     `json:"encode_ms_max"`
	SourceMsAvg    float64     `json:"source_ms_avg"`
	SRTCPRefused   uint64      `json:"srtcp_refused"`
	WriteErrors    uint64      `json:"rtp_write_errors"`
	Pacer          pacer.Stats `json:"pacer"`
	Input          *InputStats `json:"input,omitempty"`
	// What the encoder handed out, counted on the bytes the
	// packetizer got. Packets / Frames is the per-frame packet cost; for
	// H.264 NALUnits and Slices say whether "one slice a frame" is real.
	// SliceHist: frames by slice count, media.SliceBucket (0 = none or VP8,
	// 1, 2-4, 5-8, 9-16, >16).
	Packets   uint64      `json:"packets"`
	NALUnits  uint64      `json:"nal_units"`
	Slices    uint64      `json:"slices"`
	MaxSlices int         `json:"max_slices_per_frame"`
	SliceHist [6]uint64   `json:"slice_hist"`
	Files     *FilesStats `json:"files,omitempty"`
}

type Agent struct {
	cfg Config
	C   Counters

	connected atomic.Bool
	sessions  atomic.Int32 // sessions that hold a capture now (InSession)
	mu        sync.Mutex
	last      *Stats
}

func New(cfg Config) (*Agent, error) {
	if !cfg.Server.IsValid() || cfg.Server.Addr().IsUnspecified() {
		return nil, errors.New("streamer: the server must be one address and port")
	}
	if len(cfg.Priv) != ed25519.PrivateKeySize || len(cfg.RelayPub) != ed25519.PublicKeySize || len(cfg.GrantPub) != ed25519.PublicKeySize || cfg.Device == "" {
		return nil, errors.New("streamer: device key, pinned server key, grant key and device id are required")
	}
	if cfg.Product != nil {
		if cfg.Product.Tunnel <= 0 || cfg.Device != ProductDeviceID(cfg.Product.Tunnel) {
			return nil, errors.New("streamer: a product PC's device id is t<tunnel id>")
		}
	}
	if cfg.FPS <= 0 {
		cfg.FPS = 30
	}
	if cfg.PacerBurst <= 0 {
		cfg.PacerBurst = 3
	}
	if cfg.MinBps <= 0 {
		cfg.MinBps = 150_000
	}
	if cfg.MaxBps <= 0 {
		cfg.MaxBps = 4_000_000
	}
	if cfg.StartBps <= 0 {
		cfg.StartBps = 1_500_000
	}
	if cfg.GrantSkew <= 0 {
		cfg.GrantSkew = DefaultGrantSkew
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = DefaultBackoffMin
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultBackoffMax
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = cfg.BackoffMin
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = DefaultStableAfter
	}
	if cfg.EarlyWithin <= 0 {
		cfg.EarlyWithin = DefaultEarlyWithin
	}
	if cfg.EarlyAfter <= 0 {
		cfg.EarlyAfter = DefaultEarlyAfter
	}
	if cfg.RefusedAfter <= 0 {
		cfg.RefusedAfter = DefaultRefusedAfter
	}
	if cfg.EarlyMin <= 0 {
		cfg.EarlyMin = DefaultEarlyMin
	}
	if cfg.EarlyMax < cfg.EarlyMin {
		cfg.EarlyMax = max(DefaultEarlyMax, cfg.EarlyMin)
	}
	if cfg.Dial == nil {
		cfg.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "tcp4", addr)
		}
	}
	if cfg.NoPictureAfter <= 0 {
		cfg.NoPictureAfter = DefaultNoPictureAfter
	}
	if cfg.HangAfter <= 0 {
		cfg.HangAfter = 10 * time.Second
	}
	if cfg.OnHung == nil {
		logf := cfg.Logf
		cfg.OnHung = func(why string) {
			if logf != nil {
				logf("%s; ending the worker (exit 3) so the service starts a fresh one", why)
			}
			os.Exit(svcpipe.ExitHung) // the service counts it (winsvc.WorkerEnded), the next worker holds ready off
		}
	}
	if cfg.DialUDP == nil {
		cfg.DialUDP = func(r netip.AddrPort) (net.Conn, error) { return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r)) }
	}
	return &Agent{cfg: cfg}, nil
}

func (a *Agent) logf(f string, x ...any) {
	if a.cfg.Logf != nil {
		a.cfg.Logf(f, x...)
	}
}

func (a *Agent) Connected() bool { return a.connected.Load() }

// InSession: a session runs now (pcready never probes the encoder beside one).
func (a *Agent) InSession() bool { return a.sessions.Load() > 0 }

// statusWord: the payload of a keep-alive. Product only, and only with a tracker; else nothing.
// pace is the connection's own (pcready.Pacer): ingest ends a connection that changes its word
// too often, so a change that does not take `ready` back may be held; again says for how long.
func (a *Agent) statusWord(pace *pcready.Pacer) (payload []byte, again time.Duration) {
	if a.cfg.Product == nil || a.cfg.Ready == nil {
		return nil, 0
	}
	w, again := pace.Next(time.Now(), a.cfg.Ready.Word())
	return w.Marshal(), again
}
func (a *Agent) LastStats() *Stats { a.mu.Lock(); defer a.mu.Unlock(); return a.last }

// Run keeps the control connection up until ctx ends: dial, prove, serve;
// on loss wait as Backoff says (backoff.go: bounded at BackoffMax, with
// jitter, reset by a connection that was up StableAfter) and dial again.
func (a *Agent) Run(ctx context.Context) error {
	b := Backoff{Min: a.cfg.BackoffMin, Max: a.cfg.BackoffMax, StableAfter: a.cfg.StableAfter, Rand: mrand.Int63n,
		EarlyWithin: a.cfg.EarlyWithin, EarlyAfter: a.cfg.EarlyAfter, EarlyMin: a.cfg.EarlyMin, EarlyMax: a.cfg.EarlyMax,
		RefusedAfter: a.cfg.RefusedAfter}
	for ctx.Err() == nil {
		up, byPeer, refused, err := a.once(ctx)
		if ctx.Err() != nil {
			return nil
		}
		var wait time.Duration
		if refused {
			wait = b.NextRefused()
		} else {
			wait = b.NextEnded(up, byPeer)
		}
		n, slow := b.Early()
		switch {
		case refused:
			// Its own line and counter; slow from the tenth in a row
			a.C.HandshakeRefused.Add(1)
			rn, rslow := b.Refused()
			if rslow > 0 {
				a.logf("control connection: the SERVER closed the connection during the handshake (%v), %d times in a row: slow redial, next dial in %s (ceiling %s; quick again once a connection comes up). The server does not know this device or its key (removed there, or enrolled again elsewhere), or it cannot look devices up right now",
					err, rn, wait.Round(time.Second), rslow)
			} else {
				a.logf("control connection: the server closed the connection during the handshake: %v (%d in a row); next dial in %s", err, rn, wait.Round(time.Millisecond))
			}
		case byPeer && up < a.cfg.EarlyWithin && slow > 0:
			// Its own line, so worker.log says why this PC is never offered
			a.C.EarlyCloses.Add(1)
			a.logf("control connection: the SERVER ended it %s after the handshake (%v), %d times in a row: slow redial, next dial in %s (ceiling %s; quick again once a connection lives %s). Either the server refuses what this streamer says, or another streamer with this device's key is connected",
				up.Round(time.Millisecond), err, n, wait.Round(time.Second), slow, a.cfg.EarlyWithin)
		case byPeer:
			if up < a.cfg.EarlyWithin {
				a.C.EarlyCloses.Add(1)
			}
			a.logf("control connection: the server ended it: %v (was up %s; %d early in a row); next dial in %s", err, up.Round(time.Millisecond), n, wait.Round(time.Millisecond))
		default:
			a.logf("control connection lost: %v (was up %s); next dial in %s", err, up.Round(time.Millisecond), wait.Round(time.Millisecond))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
	return nil
}

// once dials, proves and serves one control connection. up is how long it
// was up after the handshake (0 when the dial or the handshake failed). byPeer: it came up and
// the PEER closed it (peerClosed; never for a dial or a handshake that failed). refused: the
// handshake failed and the PEER closed the connection during it (never for a handshake
// that timed out or failed for another reason).
func (a *Agent) once(ctx context.Context) (up time.Duration, byPeer, refused bool, err error) {
	a.C.Dials.Add(1)
	c, err := a.cfg.Dial(ctx, a.cfg.Server.String())
	if err != nil {
		return 0, false, false, err
	}
	defer c.Close()
	// pcctl says why a handshake failed in words only (its file is a pinned copy): the first
	// error the connection itself gave during it is kept here.
	hc := &firstErrConn{Conn: c}
	cc, err := pcctl.Connect(hc, a.cfg.Device, a.cfg.Priv, a.cfg.RelayPub)
	if err != nil {
		a.C.HandshakeFailed.Add(1)
		return 0, false, ctx.Err() == nil && peerClosed(hc.first()), err
	}
	t0 := time.Now()
	a.C.Connected.Add(1)
	a.connected.Store(true)
	defer a.connected.Store(false)
	a.logf("control connection to %s up (device %q)", a.cfg.Server, a.cfg.Device)
	var first error
	err = a.serve(ctx, cc, &first)
	up = time.Since(t0)
	if up <= 0 {
		up = time.Nanosecond // it did come up
	}
	return up, ctx.Err() == nil && peerClosed(first), false, err
}

// DefaultNoPictureAfter: Config.NoPictureAfter's default.
const DefaultNoPictureAfter = 5 * time.Second

// DefaultGrantSkew: the worker's slack on a grant's expiry, and the
// service's: one value, so the service never honours a grant longer than the
// worker does.
const DefaultGrantSkew = 10 * time.Minute

type pending struct {
	start pcctl.Start
	nonce [grant.NonceLen]byte
	at    time.Time
	box   *ecdh.PrivateKey
	boxP  [grant.BoxLen]byte
	renew bool
}

// *first is set to the FIRST thing that ended the connection when its read failed (a keep-alive
// that could not be written comes before the read that then fails on our own close).
func (a *Agent) serve(parent context.Context, cc *pcctl.Conn, first *error) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	go func() { <-ctx.Done(); cc.Close() }()

	var mu sync.Mutex
	var cur *sess
	var pend *pending // under mu: a renew's nonce from the service is set off the control reader
	current := func() *sess { mu.Lock(); defer mu.Unlock(); return cur }
	setPend := func(p *pending) { mu.Lock(); pend = p; mu.Unlock() }

	// keep-alive: often while a session runs, rarely while idle. In product mode it carries the
	// status word (device signals): the first one at once, so ingest hears `ready` on THIS
	// connection without waiting IdleAlive, and one more whenever the word changed (paced per
	// connection: pcready.Pacer; a held change goes out the moment its gap is over).
	var changes <-chan struct{}
	if a.cfg.Product != nil && a.cfg.Ready != nil {
		changes = a.cfg.Ready.Changes()
	}
	go func() {
		first := changes != nil
		var pace pcready.Pacer
		var held time.Duration
		for {
			d := pcctl.IdleAlive
			if current() != nil {
				d = pcctl.SessionAlive
			}
			if held > 0 && held < d {
				d = held
			}
			if first {
				first, d = false, 0
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			case <-changes:
			}
			var word []byte
			word, held = a.statusWord(&pace)
			if err := cc.Write(pcctl.TypeAlive, word); err != nil {
				cancel(err)
				return
			}
		}
	}()
	refuse := func(why string) {
		a.C.LastRefusal.Store(why)
		_ = cc.Write(pcctl.TypeRefused, []byte(why))
	}
	for {
		typ, p, err := cc.Read()
		if err != nil {
			cancel(err)
			*first = context.Cause(ctx) // this read's error unless something cancelled before it failed
			if s := current(); s != nil {
				// The session's own watchdog acts after HangAfter; this
				// wait is bounded too, so serve returns even when OnHung does
				// not end the process (tests).
				select {
				case <-s.done:
				case <-time.After(a.cfg.HangAfter + time.Second):
				}
			}
			return err
		}
		switch typ {
		case pcctl.TypeAlive:
		case pcctl.TypeStart:
			st, ok := pcctl.ParseStart(p)
			if !ok {
				a.C.ProtocolErrors.Add(1)
				refuse("start not understood")
				continue
			}
			a.C.Starts.Add(1)
			if old := current(); old != nil && a.cfg.Product != nil && old.serverStopped.Load() {
				// Product: ingest frees the PC the moment it ends a session and may start the
				// next one (a page that reconnects) while this one is still letting go of its
				// capture. Wait for it, bounded, instead of answering busy.
				select {
				case <-old.released:
				case <-time.After(ReleaseWait):
				}
			}
			if current() != nil {
				refuse("busy")
				continue
			}
			n, err := a.newNonce(grant.Start)
			if errors.Is(err, errServiceNonce) {
				a.logf("start refused: %v", err)
				refuse("busy: the service gave no nonce")
				continue
			}
			if err != nil {
				return err
			}
			bk, bp, err := grant.NewBox()
			if err != nil {
				return err
			}
			setPend(&pending{start: st, nonce: n, at: time.Now(), box: bk, boxP: bp})
			if err := cc.Write(pcctl.TypeNonce, nonceMsg(st.Session, n, bp)); err != nil {
				return err
			}
		case pcctl.TypeRenew:
			s := current()
			if s == nil {
				continue
			}
			if a.serviceMintsNonces() {
				// The service's pipe may be busy with a clipboard request for seconds: ask it off the
				// control reader, so input keeps flowing; ingest waits its step for the nonce.
				go func() {
					n, err := a.newNonce(grant.Renew)
					if err != nil {
						// no renew this time: the grant runs out at its own expiry unless the next works
						a.logf("session %x: renew skipped: %v", s.start.Session[:4], err)
						return
					}
					mu.Lock()
					if cur != s {
						mu.Unlock()
						return
					}
					pend = &pending{start: s.start, nonce: n, at: time.Now(), boxP: s.boxP, renew: true}
					mu.Unlock()
					if err := cc.Write(pcctl.TypeNonce, nonceMsg(s.start.Session, n, s.boxP)); err != nil {
						cancel(err)
					}
				}()
				continue
			}
			n, err := a.newNonce(grant.Renew)
			if err != nil {
				return err
			}
			setPend(&pending{start: s.start, nonce: n, at: time.Now(), boxP: s.boxP, renew: true})
			if err := cc.Write(pcctl.TypeNonce, nonceMsg(s.start.Session, n, s.boxP)); err != nil {
				return err
			}
		case pcctl.TypeGrant:
			mu.Lock()
			pd := pend
			pend = nil // single use, whatever happens below
			mu.Unlock()
			if pd == nil || time.Since(pd.at) > StepTimeout {
				a.C.GrantRefused.Add(1)
				refuse("grant: no start is waiting for one")
				continue
			}
			if pd.renew {
				s := current()
				if s == nil || s.start.Session != pd.start.Session {
					continue
				}
				g, err := a.verify(pd, p, grant.Renew, s.link)
				if err != nil {
					// A renew that does not verify ends the session: its old
					// grant runs out anyway, and input stops at that time.
					a.C.GrantRefused.Add(1)
					s.cancel(asRevoke(fmt.Errorf("renew refused: %w", err)))
					continue
				}
				// The service checks the same grant itself and ends its own
				// record on other rights: it is handed every renew that
				// verified here, whatever the rights say.
				s.renewToService(pd.nonce, pd.boxP, p)
				if err := s.renewed(g); err != nil {
					// Other rights END the session; the page connects
					// again and the authorise step gives a new start grant.
					a.C.RightsChanged.Add(1)
					s.cancel(err)
				}
				continue
			}
			g, err := a.verify(pd, p, grant.Start, pd.start.Link)
			if err != nil {
				a.C.GrantRefused.Add(1)
				a.logf("start refused: %v", err)
				refuse(err.Error())
				continue
			}
			var key []byte
			if g.Rights.NeedsKey() {
				if key, err = g.open(pd.box); err != nil {
					a.C.GrantRefused.Add(1)
					refuse(err.Error())
					continue
				}
			}
			// Proven. The worker's word for `status` first: a session it
			// cannot record is not started. Only then does any capture exist.
			if a.cfg.OnSession != nil {
				if err := a.cfg.OnSession(true); err != nil {
					clear(key)
					a.logf("start refused: the session state could not be written: %v", err)
					refuse("busy: the session state could not be written")
					_ = a.cfg.OnSession(false)
					continue
				}
			}
			s := newSess(ctx, a, cc, pd.start)
			s.key, s.boxP, s.nonce, s.wire = key, pd.boxP, pd.nonce, append([]byte(nil), p...)
			s.gs = &grantState{rights: g.Rights, expiry: g.expiry, skew: a.skew()}
			s.link = g.link
			mu.Lock()
			cur = s
			mu.Unlock()
			cc.SetDeadAfter(pcctl.SessionDead)
			a.C.Sessions.Add(1)
			a.sessions.Add(1)
			go func() {
				err := s.run()
				a.sessions.Add(-1)
				// device signals: a capture or encoder error takes `ready` back until the
				// encoder check passes again; frames with no such error prove the encoder
				// (a capture failure is kept apart; the encoder check, which
				// encodes a synthetic picture, never clears it)
				if s.capFault.Load() && s.sentFrames() {
					// Frames went out, then the source failed (a lock, a
					// UAC prompt, a mode change?). Held off, not doubled.
					a.cfg.Ready.CaptureLost(trim(fmt.Sprint(err), 120), s.frames(), time.Since(s.t0))
				} else if s.capFault.Load() {
					a.cfg.Ready.CaptureFailed(trim(fmt.Sprint(err), 120))
				} else if s.pcFault.Load() {
					a.cfg.Ready.SessionFailed(trim(fmt.Sprint(err), 120))
				} else if d, none := s.noPicture(); none {
					// The source opened, was asked for d and never gave
					// one picture, with no error. Neither proved nor failed before: such a PC
					// stayed ready for ever. Filed as a capture failure (held, doubling).
					a.cfg.Ready.CaptureFailed(fmt.Sprintf("the source opened and gave no picture in %s (the session ended: %s)", d.Round(time.Second), trim(fmt.Sprint(err), 60)))
				} else if s.sentFrames() {
					a.cfg.Ready.SessionProved()
				}
				s.forgetKeys() // the input key goes with the session
				if a.cfg.OnSession != nil {
					defer func() {
						if err := a.cfg.OnSession(false); err != nil {
							a.logf("session state: %v (status says running until the next write)", err)
						}
					}()
				}
				a.logf("session %x: ended: %v", pd.start.Session[:4], err)
				why := "ended"
				if err != nil {
					why = err.Error()
				}
				// Product: ingest treats a Stop from a PC that holds no session as a protocol
				// error and closes the control connection (stream/ingest pcs.go read). A session
				// the SERVER stopped is already gone there: say nothing.
				if a.cfg.Product == nil || !s.serverStopped.Load() {
					_ = cc.Write(pcctl.TypeStop, []byte(trim(why, 200)))
				}
				mu.Lock()
				if cur == s {
					cur = nil
				}
				mu.Unlock()
				close(s.released)
				cc.SetDeadAfter(pcctl.IdleDead)
			}()
		case pcctl.TypeGo:
			if s := current(); s != nil {
				s.goOnce.Do(func() { close(s.goCh) })
			}
		case pcctl.TypeRate:
			if s := current(); s != nil {
				if v, ok := pcctl.ParseU32(p); ok {
					s.setRate(int(v))
				}
			}
		case pcctl.TypeStop:
			if s := current(); s != nil {
				s.serverStopped.Store(true)
				revoked, why := pcctl.ParseStop(p)
				err := fmt.Errorf("stopped by the server: %s", trim(why, 200))
				if revoked {
					err = asRevoke(err) // the byte, not the text
				}
				s.cancel(err)
			}
		case pcctl.TypeInput:
			if s := current(); s != nil {
				s.ic.Received.Add(1)
				select {
				case s.inputCh <- p:
				default:
					s.ic.Overflow.Add(1) // never block the control reader
				}
			}
		case pcctl.TypeRelease:
			if s := current(); s != nil {
				s.ic.Releases.Add(1)
				select {
				case s.releaseCh <- struct{}{}:
				default: // one is already waiting
				}
			}
		default:
			// The server sent something a PC never receives: end the connection.
			a.C.ProtocolErrors.Add(1)
			return fmt.Errorf("control: unexpected type %q", typ)
		}
	}
}

func nonceMsg(session [16]byte, n [grant.NonceLen]byte, box [grant.BoxLen]byte) []byte {
	b := append(append([]byte{}, session[:]...), n[:]...)
	return append(b, box[:]...)
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- one session -----------------------------------------------------------

type sess struct {
	a      *Agent
	cc     *pcctl.Conn
	start  pcctl.Start
	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}
	goCh   chan struct{}
	goOnce sync.Once

	enc   media.Encoder
	pace  *pacer.Pacer
	cache *RTXCache
	ssrc  uint32
	pt    uint8
	t0    time.Time
	keyAt atomic.Int64
	maxB  int

	mu sync.Mutex
	st Stats

	// input
	key           []byte // the input key, opened from the grant (nil: no input right)
	boxP          [grant.BoxLen]byte
	nonce         [grant.NonceLen]byte
	wire          []byte
	serverStopped atomic.Bool // the session ended by the server's Stop
	pcFault       atomic.Bool // the source or the encoder failed (device signals: not ready)
	capFault      atomic.Bool // ... and it was the source (capture), not the encoder
	// When the capture loop began asking the source for pictures (unix
	// nanoseconds, 0 = never), and whether the source ever gave one.
	capBegan   atomic.Int64
	gotPicture atomic.Bool
	released   chan struct{} // closed once the agent no longer holds this session
	link       uint64        // the link the START grant named (a renew must name the same)
	gs         *grantState
	inputCh    chan []byte
	releaseCh  chan struct{}
	ic         inputCounters
	notice     string
	wr         func(byte, []byte) error // tests only: the input loop's writes
	fc         filesCounters            // files
	filesDone  chan struct{}            // closed when the files loop ended (nil: none)
	listSeq    xfer.ListSeq             // the listing sequence, per SESSION
}

// renewed: a renew grant with the session's own rights moves the expiry
// (only forward). Other rights, fewer or more, are an error and the caller
// ends the session (grant.RenewKeeps): a live session's rights never
// change, so the applier, ingest's gate and the service never disagree.
func (x *sess) renewed(g checked) error {
	x.gs.mu.Lock()
	defer x.gs.mu.Unlock()
	if err := grant.RenewKeeps(x.gs.rights, g.Rights); err != nil {
		return err
	}
	if e := g.expiry; e.After(x.gs.expiry) {
		x.gs.expiry = e
	}
	return nil
}

// renewToService: the service verifies the same renew grant itself and
// extends its own record, or ends it on other rights. Off the control reader: the pipe
// may be busy with a clipboard request for seconds.
func (x *sess) renewToService(n [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) {
	svc := x.a.cfg.Service
	if svc == nil {
		return
	}
	w := append([]byte(nil), wire...)
	go func() {
		if r := svc.Renew(n, box, w); r != input.Applied {
			x.a.logf("session %x: the service did not take the renew: %s (its record lapses at the old expiry, or ended on other rights)", x.start.Session[:4], r)
		}
	}()
}

func newSess(parent context.Context, a *Agent, cc *pcctl.Conn, st pcctl.Start) *sess {
	ctx, cancel := context.WithCancelCause(parent)
	x := &sess{a: a, cc: cc, start: st, ctx: ctx, cancel: cancel, done: make(chan struct{}), goCh: make(chan struct{}), released: make(chan struct{}),
		inputCh: make(chan []byte, 256), releaseCh: make(chan struct{}, 1),
		gs: &grantState{rights: grant.View}}
	x.maxB = a.cfg.MaxBps
	if m := int(st.MaxKbps) * 1000; m > 0 && m < x.maxB {
		x.maxB = m
	}
	x.pace = pacer.New(a.cfg.StartBps*11/10, a.cfg.PacerBurst)
	x.cache = NewRTXCache(2048)
	x.t0 = time.Now()
	go x.watchdog()
	return x
}

// watchdog: from the moment the session is told to end (a stop
// from the server, the control connection lost, an error of its own), its
// goroutines must be done within HangAfter. The only waits without a limit
// are inside the source and the encoder (Media Foundation's COM thread, the
// GPU driver): if run has not returned by then, one of them is hung, and
// only a new process gets the PC back.
func (x *sess) watchdog() {
	select {
	case <-x.done:
		return
	case <-x.ctx.Done():
	}
	t := time.NewTimer(x.a.cfg.HangAfter)
	defer t.Stop()
	select {
	case <-x.done:
	case <-t.C:
		x.a.C.Hung.Add(1)
		x.a.cfg.OnHung(fmt.Sprintf("session %x: still not ended %s after it was told to (%v): a capture or encoder call is hung",
			x.start.Session[:4], x.a.cfg.HangAfter, context.Cause(x.ctx)))
	}
}

func (x *sess) count(f func(*Stats)) { x.mu.Lock(); f(&x.st); x.mu.Unlock() }

// noPicture: the capture loop asked the source for at least
// NoPictureAfter and it never gave a picture (and never an error: that is capFault). A session
// that ended sooner than that says nothing either way, as before.
func (x *sess) noPicture() (time.Duration, bool) {
	began := x.capBegan.Load()
	if began == 0 || x.gotPicture.Load() {
		return 0, false
	}
	d := time.Since(time.Unix(0, began))
	return d, d >= x.a.cfg.NoPictureAfter
}

func (x *sess) sentFrames() bool { return x.frames() > 0 }
func (x *sess) frames() int      { x.mu.Lock(); defer x.mu.Unlock(); return int(x.st.Frames) }

type ready struct {
	codec   media.Codec
	enc     string
	capture string
	w, h    int
	err     error
}

func (x *sess) run() (err error) {
	defer close(x.done)
	defer x.cancel(nil)
	go x.expiryWatch()
	cfg := x.a.cfg

	rdy := make(chan ready, 1)
	start := make(chan *packetize.Packetizer, 1)
	capDone := make(chan struct{})
	go x.captureLoop(rdy, start, capDone)
	defer func() { x.cancel(nil); <-capDone }()
	var r ready
	select {
	case r = <-rdy:
		if r.err != nil {
			return r.err
		}
	case <-x.ctx.Done():
		return context.Cause(x.ctx)
	}

	// The UDP socket: connected to the server's address (the one we dialled)
	// and the media port it named. Nothing else is ever sent to or read from.
	media0 := netip.AddrPortFrom(cfg.Server.Addr(), x.start.MediaPort)
	uc, err := cfg.DialUDP(media0)
	if err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	defer uc.Close()
	keys, err := pcleg.Derive(x.cc.MediaSecret, x.start.Session)
	if err != nil {
		return err
	}
	enc, dec, err := keys.Contexts(true)
	if err != nil {
		return err
	}
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	x.ssrc = binary.BigEndian.Uint32(sb[:]) | 1
	x.pt = 96
	if r.codec == media.H264 {
		x.pt = 102
	}
	port := uint16(0)
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(la.Port)
	}
	// The notice: asked for BEFORE the PC says hello, so before any
	// frame leaves. The service shows it from the grant it checks itself.
	x.notice = "not_in_this_build"
	if svc := cfg.Service; svc != nil {
		x.notice = svc.SessionStart(x.nonce, x.boxP, cfg.Device, x.wire)
		// The service hears the end WITH its reason, and only after the
		// files part sent its own abort and had its answer (run waits for
		// filesDone below, before this defer runs)
		defer func() { svc.SessionEnd(revokeCause(context.Cause(x.ctx))) }()
		if x.notice != "shown" && x.notice != "no_user" && !cfg.NoticeOptional {
			return fmt.Errorf("the notice could not be shown on the PC (%s)", x.notice)
		}
	}
	inputBuild := "none"
	if cfg.NewInjector != nil {
		inputBuild = "scancode"
	}
	h := pcctl.Hello{Proto: 3, Codec: string(r.codec), W: r.w, H: r.h, FPS: cfg.FPS, Encoder: r.enc, Capture: r.capture, UDPPort: port, SSRC: x.ssrc,
		Input: inputBuild, Gen: 1, Notice: x.notice}
	if r.codec == media.H264 {
		h.Fmtp = media.H264Fmtp
	}
	if err := x.cc.Write(pcctl.TypeHello, h.Marshal()); err != nil {
		return err
	}
	select {
	case <-x.goCh:
	case <-time.After(StepTimeout):
		return errors.New("the server did not say go")
	case <-x.ctx.Done():
		return context.Cause(x.ctx)
	}

	pz, err := packetize.New(r.codec, uint16(time.Now().UnixNano()), uint32(time.Now().UnixNano()))
	if err != nil {
		return err
	}
	x.setRate(cfg.StartBps)
	start <- pz

	var sendMu sync.Mutex
	go x.pace.Run(x.ctx.Done(), func(k *rtp.Packet) {
		now := time.Now()
		cfg.Frames.Line("P", k.Timestamp, k.SequenceNumber, framelog.Us(now), b2i(k.Marker))
		hd := pcleg.Stamp(k.Header, x.t0, now)
		b, err := (&rtp.Packet{Header: hd, Payload: k.Payload}).Marshal()
		if err == nil {
			sendMu.Lock()
			b, err = enc.EncryptRTP(nil, b, nil)
			sendMu.Unlock()
		}
		if err == nil {
			_, err = uc.Write(b)
		}
		if err != nil {
			x.count(func(s *Stats) {
				if s.WriteErrors++; s.WriteErrors == 1 {
					x.a.logf("first RTP write error: %v", err)
				}
			})
		}
	})
	go x.rtcpLoop(uc, dec)
	go x.statsLoop()
	if x.filesWanted() {
		x.filesDone = make(chan struct{})
		go x.filesLoop() // only now, after the server said go
	}
	inDone := make(chan struct{})
	go x.inputLoop(r.w, r.h, inDone)
	<-x.ctx.Done()
	<-inDone // every key this session pressed is released before run returns
	if x.filesDone != nil {
		// The files worker's abort (delete on a revoke) is answered
		// before the service is told the session ended. Bounded: the
		// worker's own waits are 15 s per request.
		select {
		case <-x.filesDone:
		case <-time.After(filesEndWait):
			x.a.logf("session %x: the files part did not end within %s", x.start.Session[:4], filesEndWait)
		}
	}
	return context.Cause(x.ctx)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (x *sess) setRate(bps int) {
	cfg := x.a.cfg
	if bps < cfg.MinBps {
		bps = cfg.MinBps
	}
	if bps > x.maxB {
		bps = x.maxB
	}
	if e := x.enc; e != nil {
		e.SetBitrate(bps * 9 / 10)
	}
	x.pace.SetRate(bps * 11 / 10)
	cfg.Frames.Line("T", framelog.Us(time.Now()), bps)
	x.count(func(s *Stats) { s.TargetBps = bps; s.RateMsgs++ })
}

// rtcpLoop: what the server asks. NACK = send those packets again (through
// the pacer). PLI/FIR = a key frame, at most one in 500 ms.
func (x *sess) rtcpLoop(uc net.Conn, dec *srtp.Context) {
	buf := make([]byte, 1500)
	for {
		n, err := uc.Read(buf)
		if err != nil {
			return
		}
		plain, err := dec.DecryptRTCP(nil, buf[:n], nil)
		if err != nil {
			x.count(func(s *Stats) { s.SRTCPRefused++ })
			continue
		}
		pkts, err := rtcp.Unmarshal(plain)
		if err != nil {
			continue
		}
		now := time.Now()
		for _, p := range pkts {
			switch r := p.(type) {
			case *rtcp.TransportLayerNack:
				for _, pair := range r.Nacks {
					for _, seq := range pair.PacketList() {
						x.count(func(s *Stats) { s.NacksRx++ })
						if k := x.cache.Get(seq, now); k != nil {
							if x.pace.PushRTX(k, now) {
								x.count(func(s *Stats) { s.RTXSent++ })
							}
						} else {
							x.count(func(s *Stats) { s.RTXMiss++ })
						}
					}
				}
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				x.count(func(s *Stats) { s.PLIRx++ })
				x.a.cfg.Frames.Line("L", framelog.Us(now))
				x.askKey(now)
			}
		}
	}
}

func (x *sess) askKey(now time.Time) {
	ms := now.UnixMilli()
	last := x.keyAt.Load()
	if ms-last < 500 || !x.keyAt.CompareAndSwap(last, ms) {
		return
	}
	if e := x.enc; e != nil {
		e.RequestKeyFrame()
		x.count(func(s *Stats) { s.PLIActed++ })
	}
}

func (x *sess) statsLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-x.ctx.Done():
			return
		case <-t.C:
		}
		x.mu.Lock()
		x.st.Pacer = x.pace.Stats()
		x.st.Files = x.filesStats()
		st := x.st
		x.mu.Unlock()
		x.a.mu.Lock()
		x.a.last = &st
		x.a.mu.Unlock()
		b, _ := json.Marshal(st)
		if err := x.cc.Write(pcctl.TypeStats, b); err != nil {
			x.cancel(err)
			return
		}
	}
}

// captureLoop owns the source and the encoder, on one OS thread.
func (x *sess) captureLoop(rdy chan<- ready, start <-chan *packetize.Packetizer, done chan<- struct{}) {
	defer close(done)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cfg := x.a.cfg

	src, err := cfg.NewSource()
	if err != nil {
		x.pcFault.Store(true)
		x.capFault.Store(true)
		rdy <- ready{err: fmt.Errorf("source: %w", err)}
		return
	}
	defer src.Close()
	w, h := src.Size()
	enc, err := cfg.NewEncoder(x.start.Codec, media.EncoderConfig{W: w, H: h, FPS: cfg.FPS, BitrateBps: cfg.StartBps * 9 / 10,
		RefreshPeriod: cfg.RefreshPeriod, KeyMaxBytes: cfg.KeyMaxBytes})
	if err != nil {
		x.pcFault.Store(true)
		rdy <- ready{err: fmt.Errorf("encoder: %w", err)}
		return
	}
	defer enc.Close()
	x.enc = enc
	x.count(func(s *Stats) { s.Encoder, s.Capture, s.W, s.H = enc.Name(), src.Name(), w, h })
	rdy <- ready{codec: enc.Codec(), enc: enc.Name(), capture: src.Name(), w: w, h: h}

	var pz *packetize.Packetizer
	select {
	case pz = <-start:
	case <-x.ctx.Done():
		return
	}

	x.capBegan.Store(time.Now().UnixNano())
	interval := time.Second / time.Duration(cfg.FPS)
	next := time.Now()
	var last *media.Frame
	var encSum, srcSum float64
	for x.ctx.Err() == nil {
		now := time.Now()
		if d := next.Sub(now); d > 0 {
			time.Sleep(d)
		}
		next = next.Add(interval)
		if time.Since(next) > 5*interval {
			next = time.Now()
		}
		if np, oldest := x.pace.Backlog(time.Now()); oldest > 120*time.Millisecond {
			cfg.Frames.Line("K", framelog.Us(time.Now()), np, oldest.Milliseconds())
			x.count(func(s *Stats) { s.SkippedBacklog++ })
			continue
		}
		t0 := time.Now()
		f, err := src.Next(interval / 2)
		if err != nil {
			if x.ctx.Err() == nil { // not an error of a session that is already ending
				x.pcFault.Store(true)
				x.capFault.Store(true)
			}
			x.cancel(fmt.Errorf("source: %w", err))
			return
		}
		if f == nil {
			x.count(func(s *Stats) { s.Unchanged++ })
			if last == nil {
				continue
			}
			f = last
			f.Captured = time.Now()
		} else if last == nil {
			x.gotPicture.Store(true)
		}
		last = f
		t1 := time.Now()
		ef, err := enc.Encode(f)
		if err != nil {
			if x.ctx.Err() == nil { // not an error of a session that is already ending
				x.pcFault.Store(true)
			}
			x.cancel(fmt.Errorf("encoder: %w", err))
			return
		}
		t2 := time.Now()
		if ef == nil {
			x.count(func(s *Stats) { s.EncoderNil++ })
			continue
		}
		pk := pz.Packets(ef)
		for _, p := range pk {
			p.SSRC, p.PayloadType = x.ssrc, x.pt
			x.cache.Put(p)
		}
		if cfg.Frames != nil && len(pk) > 0 {
			np, oldest := x.pace.Backlog(t2)
			cfg.Frames.Line("F", pk[0].Timestamp, framelog.Us(f.Captured), framelog.Us(t0), framelog.Us(t1), framelog.Us(t2), len(ef.Data), b2i(ef.Key), len(pk), np, oldest.Milliseconds())
		}
		x.pace.Push(pk, t2)
		em := float64(t2.Sub(t1).Microseconds()) / 1000
		encSum += em
		srcSum += float64(t1.Sub(t0).Microseconds()) / 1000
		nals, slices := 0, 0
		if ef.Codec == media.H264 {
			nals, slices = media.H264NALs(ef.Data)
		}
		x.count(func(s *Stats) {
			s.Frames++
			s.EncodedBytes += uint64(len(ef.Data))
			s.Packets += uint64(len(pk))
			s.NALUnits += uint64(nals)
			s.Slices += uint64(slices)
			s.SliceHist[media.SliceBucket(slices)]++
			if slices > s.MaxSlices {
				s.MaxSlices = slices
			}
			if ef.Key {
				s.KeyFrames++
				if len(ef.Data) > s.MaxKeyBytes {
					s.MaxKeyBytes = len(ef.Data)
				}
			}
			s.EncodeMsAvg = encSum / float64(s.Frames)
			s.SourceMsAvg = srcSum / float64(s.Frames)
			if em > s.EncodeMsMax {
				s.EncodeMsMax = em
			}
		})
	}
}
