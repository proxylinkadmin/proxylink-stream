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

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/framelog"
	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pacer"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcleg"
	"github.com/proxylinkadmin/proxylink-stream/pcready"
	"github.com/proxylinkadmin/proxylink-stream/screens"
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
	// Support (support.go): non-nil in the worker of a Remote Support session's temporary service.
	// Never beside Product.
	Support *Support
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
	// Repair: a lost picture (PLI) is repaired without a key frame when the encoder can (keyflight.go). Only
	// with a server that sends FIR and not PLI for whoever has no picture yet: a new viewer, the recorder.
	Repair bool
	// MoveFPS: while the screen changes it is fetched and encoded at most so many times a second; the first
	// change after a rest does not wait. 0 = no limit, but what the PC can afford with an encoder that asks for
	// that (move.go); below 0 = never a limit.
	MoveFPS int
	// StillFPS (still.go): how many times a second a picture that does not change is sent again with the
	// software H.264 encoder, once it is as sharp as it gets. 0 = encoded at every turn of the loop, as always.
	StillFPS   int
	PacerBurst int

	// Both are called only after a grant verified, on the session's locked thread.
	NewSource  func() (FrameSource, error)
	NewEncoder func(codecPref byte, c media.EncoderConfig) (media.Encoder, error)
	// EncoderUsed hears what came of each session's encoder, for the choice of the next one: that it has given
	// pictures for encoderProved, a fault while encoding, and the end with what the pictures cost. Nothing is said
	// when the worker dies in it. On the capture thread or the watchdog's; it returns soon. nil = nobody asks.
	EncoderUsed func(EncoderUse)
	// SourceDoing, EncoderDoing: the call the capture thread is in while NewSource or NewEncoder has
	// not returned yet (package doing); afterwards the object says it itself. Without them a slow open
	// is ONE call to the watchdog, so a hang once it takes HangAfter. They answer at once. nil = unknown.
	SourceDoing, EncoderDoing doing.Func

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

	// HangAfter (watchdog.go): once a session is told to end, ONE
	// call into its capture or encoder that does not return for this long
	// (default 10 s) is hung (a GPU driver that never returns from
	// ProcessInput): the session would never end, every later start would be
	// "busy" and the PC would never dial again. OnHung is called once with a
	// line that names the call; the default logs it and ends the process with
	// exit code 3 (svcpipe.ExitHung), and the service starts a fresh worker
	// (with its backoff). Tests set OnHung to record instead.
	HangAfter time.Duration
	// EndAfter: a session that has not ended this long after it was told to,
	// with no single call hung (the service, the files part, the input loop),
	// ends the worker too, or the PC would stay "busy" for ever (default 45 s,
	// DefaultEndAfter). It is NOT a hang: OnStuck, exit code 4
	// (svcpipe.ExitStuck), no hold on ready. nil = OnHung when that is set.
	EndAfter time.Duration
	OnStuck  func(why string)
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
	NewInjector func() (input.Injector, error)
	// HasConsole: does this worker's Windows session have the console? Asked often, so it answers at once.
	// Once it says no the session ends (ErrConsoleMoved). nil = never asked. A support worker's is its own.
	HasConsole     func() bool
	Service        PCService
	NoticeOptional bool
	// SeatService: the service's side of the seat with this number (seats.go). With it, and only on a managed
	// PC, several people can be on one picture, and the hello says so. nil = one person, as always.
	SeatService func(n uint16) SeatService
	// SecureDesktops: the input desktops besides "Default" input may
	// reach (inject.SecureDesktops: "Winlogon" in the input build). nil =
	// Default only. Ctrl+Alt+Del and the clipboard never go there,
	// and every key or typed text met there is a password field in the key log.
	SecureDesktops []string
	// KeyField (package keyfield): asked before a key or text
	// message is injected, what the focused element is; the answer rides in that message's ack.
	// It must answer within its own limit (keyprobe.Probe: 20 ms) and NotKnown when unsure.
	// nil = no field bit on any ack (ingest then keeps no key code).
	KeyField FieldProbe
	// ClipSeq: the window station's clipboard sequence number (GetClipboardSequenceNumber on
	// Windows), 0 when it cannot be read. It is the PC's proof that the technician's Ctrl+C or
	// Ctrl+X copied: read when such a key goes down, read again when the page
	// asks for the text after it. nil = no proof is ever given, so the page's automatic copy after
	// Ctrl+C never takes text and points to "Copy from PC".
	ClipSeq func() uint32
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

// EncoderUse: Config.EncoderUsed.
type EncoderUse struct {
	Codec    media.Codec
	Pictures uint64    // so many it has given
	Fault    string    // it opened and then failed, hung or gave nothing
	Proved   bool      // it has given pictures for encoderProved, and goes on
	Over     bool      // the session is over, or the check
	Shares   []float64 // with Over: this process's share of all the PC's processors, for each second or more in which the screen changed (afford.shares)
}

// Counters of the agent since start.
type Counters struct {
	Dials, Connected, HandshakeFailed, Starts, GrantRefused, Sessions, ProtocolErrors, Hung, Stuck, RightsChanged, EarlyCloses, HandshakeRefused, SeatsJoined, SeatsRefused, SeatDropped atomic.Uint64
	LastRefusal                                                                                                                                                                          atomic.Value // string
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
	Repairs        uint64      `json:"repairs_without_key_frame"`
	PLIAnswered    uint64      `json:"pli_answered_by_one_on_its_way"`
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
	// The rate, made visible: EncBps is the bitrate the encoder is configured with now
	// (the server's target x 0.9); TargetKbps and EncodedKbps are min/median/max over the seconds of
	// the session (encoded = bytes out of the encoder, before packets and repairs).
	EncBps      int         `json:"enc_bps"`
	TargetKbps  RateSummary `json:"target_kbps"`
	EncodedKbps RateSummary `json:"encoded_kbps"`
	// Resizes: times the screen changed size and the session went on at the new size.
	Resizes uint64 `json:"resizes"`
	// More than one screen: changes of the shown screen that were asked for, that happened because
	// the shown screen went away (or the asked one could not be shown), and that only moved its
	// place; requests the capture was given; times the session waited for flapping screens.
	ScreenSwitches uint64 `json:"screen_switches,omitempty"`
	ScreenLost     uint64 `json:"screen_lost,omitempty"`
	ScreenMoved    uint64 `json:"screen_moved,omitempty"`
	ScreenAsks     uint64 `json:"screen_asks,omitempty"`
	ScreenCalms    uint64 `json:"screen_calms,omitempty"`
	ScreenGaveUp   uint64 `json:"screen_gave_up,omitempty"`   // asked changes that showed no picture in input.SwitchWait
	ScreenOldLists uint64 `json:"screen_old_lists,omitempty"` // lists of an earlier screen that arrived after its hand-over and were dropped
	// Settling: capture ticks skipped while a new screen size had not yet lasted ResizeSettle.
	Settling uint64 `json:"settling,omitempty"`
	// StillSkipped: turns of the loop at which a settled picture was not sent again. StillSaid: pictures that
	// said "nothing changed" and were not encoded; they are in Frames too (still.go).
	StillSkipped uint64 `json:"still_skipped,omitempty"`
	StillSaid    uint64 `json:"still_said,omitempty"`
	// CPUMsPicture: what a new picture costs of processor time, measured while the screen changes, and MoveFPS:
	// the pictures a second the PC can afford with that (move.go).
	CPUMsPicture float64 `json:"cpu_ms_a_picture,omitempty"`
	MoveFPS      float64 `json:"move_fps,omitempty"`
	// Converted: how the screen's pictures became frames, when the source counts it (screen.Source).
	Converted *media.Converted `json:"converted,omitempty"`
}

type Agent struct {
	cfg Config
	C   Counters

	connected atomic.Bool
	link      linkState    // support mode only (support.go)
	holds     holders      // the input loops; LetGo is support mode only (support.go)
	sessions  atomic.Int32 // sessions that hold a capture now (InSession)
	leaving   atomic.Bool  // Leave was called: no session starts any more
	dark      atomic.Bool  // LetGo was called (support.go): no picture leaves and no session starts any more
	now       atomic.Pointer[sess]
	left      atomic.Pointer[sess] // the last session whose end was said to the server; nil again when the next one has begun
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
	if err := cfg.setSupport(); err != nil {
		return nil, err
	}
	if cfg.Product == nil || cfg.Service == nil {
		cfg.SeatService = nil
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
	if cfg.EndAfter <= 0 {
		cfg.EndAfter = DefaultEndAfter
	}
	cfg.EndAfter = max(cfg.EndAfter, cfg.HangAfter)
	if cfg.OnStuck == nil {
		cfg.OnStuck = cfg.OnHung // a caller that takes the one over never has its process ended by the other
	}
	logf := cfg.Logf
	if cfg.OnStuck == nil {
		cfg.OnStuck = func(why string) { endWorker(logf, why, svcpipe.ExitStuck, os.Exit) }
	}
	if cfg.OnHung == nil {
		// the service counts it (winsvc.WorkerEnded); from the second in a row the next worker holds ready off
		cfg.OnHung = func(why string) { endWorker(logf, why, svcpipe.ExitHung, os.Exit) }
	}
	if cfg.DialUDP == nil {
		cfg.DialUDP = func(r netip.AddrPort) (net.Conn, error) { return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r)) }
	}
	a := &Agent{cfg: cfg, link: linkState{poke: make(chan struct{}, 1)}}
	if s := cfg.Support; s != nil {
		a.holds.init()
		if s.OnLetGo != nil {
			s.OnLetGo(a.LetGo)
		}
	}
	return a, nil
}

func (a *Agent) logf(f string, x ...any) {
	if a.cfg.Logf != nil {
		a.cfg.Logf(f, x...)
	}
}

func (a *Agent) Connected() bool { return a.connected.Load() }

// InSession: a session runs now (pcready never probes the encoder beside one).
func (a *Agent) InSession() bool { return a.sessions.Load() > 0 }

// Leave: the console has gone to another Windows session, so this worker is about to be replaced. The
// session that runs lets go of the held keys and buttons, then says its end to the server as the PC's own
// Stop (sayMoved), and only then waits for its capture, its files and the service. No new one starts.
//
// Returns when all that is done and the server has answered the Stop with its own, as ingest does at every
// end. The answer gets limit; the capture, the files and the service get no more than half of it, because
// the caller then ends the process, and that must be over before the service does it. Without the answer a Stop that
// Windows took from us may still be lost: a process that ends takes with it what was not delivered yet
// (measured on Windows 11: written, and never at the server, 4 of 4).
func (a *Agent) Leave(limit time.Duration) {
	a.leaving.Store(true)
	s := a.now.Load()
	if s == nil {
		if s = a.left.Load(); s == nil {
			s = a.now.Load() // left is taken back only after now has the next one
		} else if at := s.saidAt.Load(); at != 0 && time.Since(time.Unix(0, at)) >= limit {
			return // long ended, and no answer will come any more
		} // else it ended a moment ago: is it answered?
	}
	if s == nil {
		return
	}
	a.left.CompareAndSwap(nil, s) // a connection that ends now answers for it
	s.cancel(ErrConsoleMoved)
	over, tidy := time.After(limit), time.After(limit/2)
	for _, done := range []<-chan struct{}{s.endSaid, s.answered} {
		select {
		case <-done:
		case <-over:
			return
		}
	}
	select {
	case <-s.released:
	case <-tidy:
	}
}

// statusWord: the payload of a keep-alive. Product only, and only with a tracker; else nothing.
// pace is the connection's own (pcready.Pacer): ingest ends a connection that changes its word
// too often, so a change that does not take `ready` back may be held; again says for how long.
func (a *Agent) statusWord(pace *pcready.Pacer) (payload []byte, again time.Duration) {
	if !a.cfg.ofProduct() || a.cfg.Ready == nil {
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
	if a.cfg.Support != nil {
		return a.runSupport(ctx) // its own redial rule; nothing below is asked
	}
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
	a.link.set(svcpipe.LinkUp, true)
	defer func() { a.connected.Store(false); a.link.set(svcpipe.LinkUp, false) }()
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
	seated := &connSeats{a: a, cc: cc, used: map[[16]byte]bool{}}
	current := func() *sess { mu.Lock(); defer mu.Unlock(); return cur }
	setPend := func(p *pending) { mu.Lock(); pend = p; mu.Unlock() }

	// keep-alive: often while a session runs, rarely while idle. In product mode it carries the
	// status word (device signals): the first one at once, so ingest hears `ready` on THIS
	// connection without waiting IdleAlive, and one more whenever the word changed (paced per
	// connection: pcready.Pacer; a held change goes out the moment its gap is over).
	var changes <-chan struct{}
	if a.cfg.ofProduct() && a.cfg.Ready != nil {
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
			a.readySaid(word)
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
			if s := a.left.Load(); s != nil {
				s.answer(false) // nobody answers on this connection any more
			}
			*first = context.Cause(ctx) // this read's error unless something cancelled before it failed
			if s := current(); s != nil {
				// Never a second session beside one that is still ending. The
				// session's own watchdog bounds this wait (EndAfter):
				// gaveUp is for an OnHung that does not end the process (tests).
				select {
				case <-s.done:
				case <-s.gaveUp:
				}
			}
			return err
		}
		fresh := true // input in this message may be applied (silence.go)
		if s := current(); s != nil {
			fresh = s.line.heard(time.Now(), typ == pcctl.TypeAlive)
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
			if old := current(); old != nil && a.cfg.ofProduct() && (old.serverStopped.Load() || old.saidEnd()) {
				// Product: ingest frees the PC the moment it ends a session and may start the
				// next one (a page that reconnects) while this one is still letting go of its
				// capture. Wait for it, bounded, instead of answering busy.
				select {
				case <-old.released:
				case <-time.After(ReleaseWait):
				}
			}
			if current() != nil || a.leaving.Load() || a.dark.Load() {
				refuse("busy")
				continue
			}
			if a.cfg.SeatService != nil && seated.used[st.Session] {
				refuse("this session was started before") // its media keys were used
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
			if s.liveSeat(0) == nil {
				seated.drop(0, typ, "the first person has left")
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
				if one := s.liveSeat(0); one != nil {
					one.takeRenew(pd, p)
				} else {
					seated.drop(0, typ, "the first person has left")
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
			before := a.left.Load()
			s := newSess(ctx, a, cc, pd.start)
			s.key, s.boxP, s.nonce, s.wire = key, pd.boxP, pd.nonce, append([]byte(nil), p...)
			s.gs = &grantState{rights: g.Rights, expiry: g.expiry, skew: a.skew()}
			s.link = g.link
			s.first()
			seated.used[pd.start.Session] = true
			mu.Lock()
			cur = s
			mu.Unlock()
			a.now.Store(s)
			a.left.CompareAndSwap(before, nil) // its answer, if one came, came before this session's start
			if a.leaving.Load() {              // Leave came first and did not see it
				s.cancel(ErrConsoleMoved)
			}
			cc.SetDeadAfter(SessionQuiet) // input stops earlier, at InputQuiet (silence.go)
			a.C.Sessions.Add(1)
			a.sessions.Add(1)
			go func() {
				err := s.run()
				s.supportEnded(err)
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
				s.sayEnd(why)
				mu.Lock()
				if cur == s {
					cur = nil
				}
				mu.Unlock()
				a.now.CompareAndSwap(s, nil)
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
			if s := a.left.Load(); s != nil {
				s.answer(true)
			}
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
				one := s.liveSeat(0)
				if one == nil {
					seated.drop(0, typ, "the first person has left")
					continue
				}
				one.takeInput(p, fresh)
			}
		case pcctl.TypeRelease:
			if s := current(); s != nil {
				if s.liveSeat(0) == nil {
					seated.drop(0, typ, "the first person has left")
					continue
				}
				s.ic.Releases.Add(1)
				select {
				case s.releaseCh <- struct{}{}:
				default: // one is already waiting
				}
			}
		case pcctl.TypeSeat:
			if a.cfg.SeatService == nil {
				a.C.ProtocolErrors.Add(1)
				return fmt.Errorf("control: unexpected type %q", typ) // this PC offered no seats
			}
			if err := seated.message(current(), p, fresh); err != nil {
				return err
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
	gaveUp chan struct{} // closed when the watchdog reported the session (only a test sees it: the worker ends)
	goCh   chan struct{}
	goOnce sync.Once

	encMu sync.Mutex // the encoder is swapped on a resize while setRate and askKey use it
	enc   media.Encoder
	pace  *pacer.Pacer
	cache *RTXCache
	ssrc  uint32
	pt    uint8
	t0    time.Time
	keyAt atomic.Int64
	// keyDue: a key frame was asked for and no picture was encoded since (still.go)
	keyDue atomic.Bool
	shown  shown     // which picture the viewer surely has
	flight keyFlight // the key frame on its way (keyflight.go)
	maxB   int

	picMu sync.Mutex // the capture loop writes pic, the input loop reads it
	pic   picSeen

	mu sync.Mutex
	st Stats

	seats // who is on the picture (seats.go)

	// The watchdog's marks (watchdog.go): the call the capture thread is in, what run waits for,
	// frames sent and when the capture gave its last picture (unix ns). Read without any lock.
	call, wait atomic.Pointer[callOp]
	sent       atomic.Int64
	lastPic    atomic.Int64

	line   line        // what the server says, and whether input is off for its silence (silence.go)
	lateCh chan queued // input that may be from a silence: refused

	key           []byte // the input key, opened from the grant (nil: no input right)
	boxP          [grant.BoxLen]byte
	nonce         [grant.NonceLen]byte
	wire          []byte
	serverStopped atomic.Bool // the session ended by the server's Stop
	pcFault       atomic.Bool // the source or the encoder failed (device signals: not ready)
	capFault      atomic.Bool // ... and it was the source (capture), not the encoder
	// inputHeld: the input hold word is not "" (the last state the input loop
	// wrote): files writes are not started in it
	inputHeld atomic.Bool
	// When the capture loop began asking the source for pictures (unix
	// nanoseconds, 0 = never), and whether the source ever gave one.
	capBegan   atomic.Int64
	gotPicture atomic.Bool
	released   chan struct{} // closed once the agent no longer holds this session
	endOnce    sync.Once     // sayEnd
	answerOnce sync.Once
	saidAt     atomic.Int64                  // when the end was said to the server, or was not needed any more
	answered   chan struct{}                 // closed once the server said Stop after this session's end was said, or is gone
	endSaid    chan struct{}                 // closed once the session's end was said to the server, or needs no saying
	mayHold    atomic.Bool                   // the input loop holds a key or a button down, or is about to press one
	inDone     atomic.Pointer[chan struct{}] // closed when the input loop has ended; nil: none was started
	link       uint64                        // the link the START grant named (a renew must name the same)
	gs         *grantState
	inputCh    chan queued
	releaseCh  chan struct{}
	ic         inputCounters
	notice     string
	wr         func(byte, []byte) error // tests only: the input loop's writes
	fc         filesCounters
	listSeq    xfer.ListSeq   // the listing sequence, per SESSION
	filesSpent xfer.SpentIDs  // the transfer ids this session has seen, per SESSION too (xfer/gate.go)
	resizeCh   chan [4]int    // the capture loop's new picture size and the screen's, for the input loop (newest wins)
	screenCh   chan screenMsg // the capture loop hands over another screen; it waits for the input loop (screens.go)
	listCh     chan screenMsg // the PC's list of screens changed, the shown one did not (newest wins)
	wantOut    atomic.Uint64  // the screen asked of the capture: sequence<<8 | id (0 = the main one)
	calm       atomic.Bool    // the screens flap: no screen can be asked for until they hold still
	ownWish    atomic.Uint32  // the sequence number of the session's own last wish (the calm, a change given up), 0: none
	view0      screens.View   // the capture's view when the session's source opened
	full       [2]int         // the size of the screen the session's first picture shows, for the input loop (0: the picture's own)
	target     atomic.Int64   // the server's last target (bit/s), for an encoder made mid-session
	rates      rateTrack      // under mu: target and encoded kbps per second
}

// renewed: a renew grant with the session's own rights moves the expiry
// (only forward). Other rights, fewer or more, are an error and the caller
// ends the session (grant.RenewKeeps): a live session's rights never
// change, so the applier, ingest's gate and the service never disagree.
func (x *seat) renewed(g checked) error {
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
func (s *seat) renewToService(n [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) {
	svc := s.svc
	if svc == nil {
		return
	}
	w := append([]byte(nil), wire...)
	go func() {
		if r := svc.Renew(n, box, w); r != input.Applied {
			s.x.a.logf("session %x: the service did not take the renew: %s (its record lapses at the old expiry, or ended on other rights)", s.session[:4], r)
		}
	}()
}

func newSess(parent context.Context, a *Agent, cc *pcctl.Conn, st pcctl.Start) *sess {
	ctx, cancel := context.WithCancelCause(parent)
	x := &sess{a: a, cc: cc, start: st, ctx: ctx, cancel: cancel, done: make(chan struct{}), goCh: make(chan struct{}), released: make(chan struct{}), endSaid: make(chan struct{}), answered: make(chan struct{}), gaveUp: make(chan struct{}),
		inputCh: make(chan queued, queueAll), lateCh: make(chan queued, 256), releaseCh: make(chan struct{}, 1), resizeCh: make(chan [4]int, 1),
		screenCh: make(chan screenMsg), listCh: make(chan screenMsg, 1),
		gs: &grantState{rights: grant.View}}
	x.opening, x.joinCh, x.copyCh, x.wake = map[uint16]*opening{}, make(chan joinReq), make(chan copyReq), make(chan struct{}, 1)
	x.target.Store(int64(a.cfg.StartBps))
	x.maxB = a.cfg.MaxBps
	if m := int(st.MaxKbps) * 1000; m > 0 && m < x.maxB {
		x.maxB = m
	}
	x.pace = pacer.New(a.cfg.StartBps*11/10, a.cfg.PacerBurst)
	x.cache = NewRTXCache(2048)
	x.t0 = time.Now()
	x.line.begin(x.t0)
	go x.watchdog()
	go x.sayMoved()
	go x.watchConsole()
	return x
}

// sayHello: never after the end was said (sayMoved).
func (x *sess) sayHello(p []byte) error {
	x.helloMu.Lock()
	defer x.helloMu.Unlock()
	if x.ctx.Err() != nil {
		return context.Cause(x.ctx)
	}
	x.hasHello.Store(true) // before it goes: the next one may ask as soon as the server has it
	return x.cc.Write(pcctl.TypeHello, p)
}

// endWord: a PC with seats whose start failed before its hello says "refused". The server of such a PC takes
// a Stop before the hello for a late word about the picture before, drops it and waits its whole step (5 s).
// Only once the session's context is over, so no hello follows.
func (x *sess) endWord() byte {
	x.helloMu.Lock()
	defer x.helloMu.Unlock()
	if x.a.cfg.SeatService != nil && !x.hasHello.Load() {
		return pcctl.TypeRefused
	}
	return pcctl.TypeStop
}

// sayEnd says the session's end to the server, once.
//
// Product: ingest treats a Stop from a PC that holds no session as a protocol error and closes the control
// connection. A session the SERVER stopped is already gone there: say nothing.
func (x *sess) sayEnd(why string) {
	x.endOnce.Do(func() {
		defer close(x.endSaid)
		x.saidAt.Store(time.Now().UnixNano())
		x.a.left.Store(x) // before the Stop goes: its answer may come at once
		if s := x.lastSeat; s != nil {
			s.sayEnd(errors.New(why)) // the server knows whose end it was by the number
		}
		if x.a.cfg.ofProduct() && x.serverStopped.Load() {
			x.answer(false)
			return
		}
		typ := x.endWord()
		if typ == pcctl.TypeRefused {
			x.a.C.LastRefusal.Store(why)
		}
		if err := x.cc.Write(typ, []byte(trim(why, 200))); err != nil {
			x.a.logf("session %x: its end could not be said to the server: %v", x.start.Session[:4], err)
			x.answer(false)
		} else if errors.Is(context.Cause(x.ctx), ErrConsoleMoved) {
			x.a.logf("session %x: its end was said to the server", x.start.Session[:4])
		}
	})
}

// answer: the server said Stop to a session whose end this PC said (heard), or nothing will come from it any more.
func (x *sess) answer(heard bool) {
	x.answerOnce.Do(func() {
		if heard && errors.Is(context.Cause(x.ctx), ErrConsoleMoved) {
			x.a.logf("session %x: the server knows that it ended", x.start.Session[:4])
		}
		close(x.answered)
	})
}

func (x *sess) saidEnd() bool {
	select {
	case <-x.endSaid:
		return true
	default:
		return false
	}
}

// sayMoved: when the console went to another Windows session the worker has 2 s, and less where Windows
// closes its session (the sign-in screen's), so the end is said as soon as nothing is held any more, before
// run waits for the capture, the files part or the service (measured on Windows 11: 4 of 4 were too late). Every
// other end is said when all of it is over, because the server may start the next session at once, and this
// worker has to be free for it; a worker that leaves takes none.
func (x *sess) sayMoved() {
	<-x.ctx.Done()
	err := context.Cause(x.ctx)
	if !errors.Is(err, ErrConsoleMoved) {
		return
	}
	x.a.left.Store(x)
	// An input loop that starts after this presses nothing: it looks at the context before every input, and
	// says before that look that it may hold something. One that holds nothing is not waited for longer than
	// its last answers take: in a session that Windows is closing its calls may not come back at all. The call
	// that lets a held key go may hang there too, so that wait has an end as well: the Stop then goes while
	// the loop still tries, and the server hears an end and not a lost PC.
	if in := x.inDone.Load(); in != nil {
		most := lastAnswers
		if x.mayHold.Load() {
			if most = keysUp; x.a.cfg.Support != nil {
				most = keysUpSupport
			}
		}
		enough := time.NewTimer(most)
		select {
		case <-*in:
		case <-enough.C:
			if most != lastAnswers {
				x.a.logf("session %x: a held key or button was not let go within %v: the end is said without waiting for it", x.start.Session[:4], most)
			}
		}
		enough.Stop()
	}
	x.sayEnd(err.Error())
}

const (
	lastAnswers = 50 * time.Millisecond
	// keysUp: the longest wait for held keys and buttons. Half of the 2 s a managed PC's service gives
	// (winsvc.LeaveWait), so the server's answer has the other half.
	keysUp = time.Second
	// keysUpSupport: the same in a support session, whose service gives 400 ms in all (supportsvc.leaveWait).
	keysUpSupport = 200 * time.Millisecond
	// consoleEvery: how often a session asks whether its Windows session still has the console.
	consoleEvery = 50 * time.Millisecond
)

// watchConsole: the session ends as soon as this worker sees by itself that the console went away. The
// service's word (Leave) comes too, but on a busy PC it took half a second, and Windows had closed the
// sign-in screen's session by then. Whether the worker goes is the service's to say.
func (x *sess) watchConsole() {
	has := x.a.cfg.HasConsole
	if has == nil {
		return
	}
	t := time.NewTicker(consoleEvery)
	defer t.Stop()
	for {
		select {
		case <-x.ctx.Done():
			return
		case <-t.C:
		}
		if !has() {
			x.cancel(ErrConsoleMoved)
			return
		}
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
	full    [2]int // the size of the screen that picture shows (media.Frame.Full)
	view    screens.View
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
	defer func() { x.cancel(nil); x.waiting("the capture thread's end"); <-capDone }()
	x.waiting("the capture and the encoder to open")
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
		x.waiting("the service's answer to \"session start\"")
		x.notice = svc.SessionStart(x.nonce, x.boxP, cfg.Device, x.wire)
		// The service hears the end WITH its reason, and only after the
		// files part sent its own abort and had its answer (run waits for
		// filesDone below, before this defer runs)
		defer func() {
			x.waiting("the service's answer to \"session ended\"")
			for _, s := range x.everybody() {
				s.serviceEnd()
			}
		}()
		// Before that: whoever is just coming in or leaving is done with it.
		defer func() {
			x.cancel(nil)
			x.seatMu.Lock()
			x.closing = true
			x.seatMu.Unlock()
			x.waiting("the end of those who were coming or leaving")
			x.work.Wait()
		}()
		if x.notice != "shown" && x.notice != "no_user" && !cfg.NoticeOptional {
			return fmt.Errorf("the notice could not be shown on the PC (%s)", x.notice)
		}
	}
	inputBuild := "none"
	if cfg.NewInjector != nil {
		inputBuild = "scancode"
	}
	x.view0, x.full = r.view, r.full
	h := pcctl.Hello{Proto: 3, Codec: string(r.codec), W: r.w, H: r.h, FPS: cfg.FPS, Encoder: r.enc, Capture: r.capture, UDPPort: port, SSRC: x.ssrc,
		Input: inputBuild, Gen: 1, Notice: x.notice}
	if r.codec == media.H264 {
		h.Fmtp = media.H264Fmtp
	}
	if cfg.NewInjector != nil && listed(r.view) {
		h.Outputs = 1 // this PC lists its screens and shows another one when asked
	}
	if cfg.SeatService != nil && cfg.NewInjector != nil {
		h.Lock = 1 // a managed PC with input: its service has the user's helper lock it
	}
	x.hello = h
	if cfg.SeatService != nil {
		h.Seats = pcctl.MaxSeats
	}
	if err := x.sayHello(h.Marshal()); err != nil {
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
	if cfg.Repair {
		pz.Anchors()
	}
	x.setRate(cfg.StartBps)
	start <- pz

	var sendMu sync.Mutex
	go x.pace.Run(x.ctx.Done(), func(k *rtp.Packet) {
		if x.a.dark.Load() {
			return
		}
		now := time.Now()
		x.flight.gone(k, now)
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
	if one := x.first(); one.filesWanted() {
		x.openFiles(one, true) // only now, after the server said go
	}
	inDone := make(chan struct{})
	x.inDone.Store(&inDone)
	go x.inputLoop(r.w, r.h, inDone)
	<-x.ctx.Done()
	x.waiting("the input loop's end")
	<-inDone // every key this session pressed is released before run returns
	x.seatMu.Lock()
	files := x.files
	x.seatMu.Unlock()
	if files != nil {
		// The files worker's abort (delete on a revoke) is answered
		// before the service is told the session ended. Bounded: the
		// worker's own waits are 15 s per request.
		x.waiting("the files part's end")
		x.waitFiles(files)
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
	x.target.Store(int64(bps))
	x.encMu.Lock()
	if e := x.enc; e != nil {
		e.SetBitrate(bps * 9 / 10)
	}
	x.encMu.Unlock()
	x.pace.SetRate(bps * 11 / 10)
	cfg.Frames.Line("T", framelog.Us(time.Now()), bps)
	x.count(func(s *Stats) { s.TargetBps = bps; s.EncBps = bps * 9 / 10; s.RateMsgs++ })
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
				if _, lost := r.(*rtcp.PictureLossIndication); lost && x.askRepair(now) {
					continue
				}
				x.a.cfg.Frames.Line("L", framelog.Us(now))
				x.askKey(now)
			}
		}
	}
}

func (x *sess) askKey(now time.Time) {
	if x.keyDue.Load() || x.flight.inAir(now) {
		x.count(func(s *Stats) { s.PLIAnswered++ })
		return
	}
	ms := now.UnixMilli()
	last := x.keyAt.Load()
	if ms-last < 500 || !x.keyAt.CompareAndSwap(last, ms) {
		return
	}
	x.encMu.Lock()
	e := x.enc
	if e != nil {
		e.RequestKeyFrame()
		x.keyDue.Store(true) // after the request: whoever sees this encodes a picture that is a key frame
	}
	x.encMu.Unlock()
	if e != nil {
		x.count(func(s *Stats) { s.PLIActed++ })
	}
}

// forceKey: a key frame now, whatever askKey's half second says (the input
// loop's one request per hold; askKey's limit stays for the page's requests).
func (x *sess) forceKey(now time.Time) {
	x.keyAt.Store(now.UnixMilli())
	x.encMu.Lock()
	e := x.enc
	if e != nil {
		e.RequestKeyFrame()
		x.keyDue.Store(true)
	}
	x.encMu.Unlock()
	if e != nil {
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
		x.rates.second(x.st.TargetBps, x.st.EncodedBytes)
		x.st.TargetKbps, x.st.EncodedKbps = x.rates.target.summary(), x.rates.encoded.summary()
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

// ender: a source that can be told that the session is ending (screen.Source): it then gives up opening the
// screen again, which it would else try for a while, and nobody looks at the picture any more.
type ender interface{ Ending() }

// captureLoop owns the source and the encoder, on one OS thread.
func (x *sess) captureLoop(rdy chan<- ready, start <-chan *packetize.Packetizer, done chan<- struct{}) {
	defer close(done)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cfg := x.a.cfg

	x.enter("capture open", cfg.SourceDoing)
	src, err := cfg.NewSource()
	x.leave()
	if err != nil {
		x.pcFault.Store(true)
		x.capFault.Store(true)
		rdy <- ready{err: fmt.Errorf("source: %w", err)}
		return
	}
	defer func() { x.enter("capture Close", src); src.Close(); x.leave() }()
	w, h := src.Size()
	x.enter("encoder open", cfg.EncoderDoing)
	enc, err := cfg.NewEncoder(x.start.Codec, media.EncoderConfig{W: w, H: h, FPS: cfg.FPS, BitrateBps: cfg.StartBps * 9 / 10,
		RefreshPeriod: cfg.RefreshPeriod, KeyMaxBytes: cfg.KeyMaxBytes})
	x.leave()
	if err != nil {
		x.pcFault.Store(true)
		rdy <- ready{err: fmt.Errorf("encoder: %w", err)}
		return
	}
	fresh := true // the encoder has given nothing yet: its first picture is a key frame
	x.encMu.Lock()
	x.enc = enc
	x.encMu.Unlock()
	// the encoder in use when the loop ends (a resize replaces it)
	defer func() {
		x.encMu.Lock()
		e := x.enc
		x.enc = nil
		x.encMu.Unlock()
		if e != nil {
			x.enter("encoder Close", e)
			e.Close()
			x.leave()
		}
	}()
	can := newAfford(cfg.FPS)
	gave, nothing, fault := uint64(0), 0, ""
	var since time.Time // this encoder's first picture; zero again once it is proved
	used := func(over bool) {
		if cfg.EncoderUsed == nil {
			return
		}
		u := EncoderUse{Codec: enc.Codec(), Pictures: gave, Fault: fault, Proved: !over, Over: over}
		if over {
			u.Shares = can.shares
			if gave == 0 && fault == "" && nothing >= encoderNothing {
				u.Fault = fmt.Sprintf("it gave nothing for %d pictures", nothing)
			}
		}
		cfg.EncoderUsed(u)
	}
	inside := false // in the encoder: a panic in there ends the worker, and that is no end in good order
	defer func() {
		if !inside {
			used(true) // before the encoder's Close, which may hang
		}
	}()
	x.count(func(s *Stats) {
		s.Encoder, s.Capture, s.W, s.H = enc.Name(), src.Name(), w, h
		s.EncBps = cfg.StartBps * 9 / 10
	})
	if e, ok := src.(ender); ok {
		defer context.AfterFunc(x.ctx, e.Ending)()
	}
	ss, _ := src.(ScreenSource)
	var view screens.View
	if ss != nil {
		view = ss.Screen()
	}
	full := [2]int{w, h}
	if s, ok := src.(interface{ Full() (int, int) }); ok {
		full[0], full[1] = s.Full()
	}
	if full != [2]int{w, h} {
		x.a.logf("session %x: the screen is %dx%d, its picture is made smaller: %dx%d", x.start.Session[:4], full[0], full[1], w, h)
	}
	rdy <- ready{codec: enc.Codec(), enc: enc.Name(), capture: src.Name(), w: w, h: h, full: full, view: view}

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
	var rs resizes
	inW, inH := w, h // the size the input loop has
	inFull := full   // and the screen's
	var mismatches uint64
	var mismatchSaid time.Time
	st := still{every: stillEvery(cfg.StillFPS), turn: interval}
	paced := func() bool { return st.every > 0 && enc.Name() == softwareH264 }
	var changed time.Time // when the last picture that differed was fetched
	var moves moveLimit
	var limitSaid float64 // the limit the log has, and since when
	var limitAt time.Time
	var taken bool    // and whether the encoder had it: the source writes every picture into the same frame
	var settle [2]int // a new size waiting to last ResizeSettle
	var settleAt time.Time
	// More than one screen (screens.go): the wish last given to the source, whether the session's
	// first list was said, the unasked changes of the last minute and the calm after too many.
	var lastWish uint64
	var listSaid bool
	var flaps unasked
	var calmUntil time.Time
	for x.ctx.Err() == nil {
		// A settled picture: nothing is owed at the turn, so the time until it is spent waiting for a change,
		// which then goes out at once and not at the next turn. Only where Windows wakes us (dxgi): the gdi path
		// waits by copying the screen again and again.
		rest := max(0, time.Until(next))
		calm := rest > 0 && paced() && st.calm() && !x.keyDue.Load() && src.Name() == "dxgi"
		if !calm {
			time.Sleep(rest)
			rest = 0
		}
		next = next.Add(interval)
		if time.Since(next) > 5*interval {
			next = time.Now()
		}
		if x.a.dark.Load() {
			time.Sleep(rest)
			continue // the worker is about to be ended: no picture is taken either
		}
		if np, oldest := x.pace.Backlog(time.Now()); oldest > 120*time.Millisecond {
			cfg.Frames.Line("K", framelog.Us(time.Now()), np, oldest.Milliseconds())
			x.count(func(s *Stats) { s.SkippedBacklog++ })
			time.Sleep(rest)
			continue
		}
		if ss != nil {
			if w := x.wantOut.Load(); w != lastWish {
				lastWish = w
				ss.Want(uint8(w), uint32(w>>8))
			}
		}
		t0 := time.Now()
		limit := moveFPS(cfg.MoveFPS, enc, can)
		if moves.soon(limit, interval, t0) {
			continue // the last change is too young
		}
		x.enter("capture Next", src)
		f, err := src.Next(rest + waitFor(enc, interval, time.Since(changed)))
		x.leave()
		if calm && f != nil {
			// it came before its turn: the next turn is a whole one after it, never two in one
			if n := time.Now().Add(interval); n.Before(next) {
				next = n
			}
		}
		if err != nil {
			if x.ctx.Err() == nil { // not an error of a session that is already ending
				x.pcFault.Store(true)
				x.capFault.Store(true)
			}
			x.cancel(fmt.Errorf("source: %w", err))
			return
		}
		if f != nil {
			// a picture the capture handed out now (never the last one sent again, below): the
			// input loop's hold waits for one of the new input desktop (pictureOf)
			x.lastPic.Store(time.Now().UnixNano())
			x.notePicture(src)
			if c, ok := src.(interface{ Converted() media.Converted }); ok {
				n := c.Converted()
				x.count(func(s *Stats) { s.Converted = &n })
				if n.Mismatches != mismatches {
					// the first ten, then one line in ten seconds: the count is in every session line too
					if mismatches = n.Mismatches; mismatches <= 10 || time.Since(mismatchSaid) >= 10*time.Second {
						mismatchSaid = time.Now()
						x.a.logf("session %x: Windows did not say all that changed on the screen; the picture was put right: %+v", x.start.Session[:4], n)
					}
				}
			}
		}
		if f == nil {
			x.count(func(s *Stats) { s.Unchanged++ })
			if last == nil {
				continue
			}
			f = last
			f.Captured, f.Same = time.Now(), taken
		} else {
			f.Same, taken = false, false
			changed = t0
			moves.took(limit, t0)
			st.owe()
			if last == nil {
				x.gotPicture.Store(true)
			}
		}
		if ss != nil {
			// Another screen in the picture: the input loop takes its rectangle and moves the
			// generation before anything of it is encoded, and the encoder is always a new one
			// (two screens of one size must not share a decoder's past). Not a size change of
			// the session's: it is not counted as one and does not wait ResizeSettle.
			nv, remake, ok := x.screenStep(ss, view, f, pz.Timestamp(f.Captured), listSaid, &flaps, &calmUntil)
			if !ok {
				return
			}
			view, listSaid = nv, true
			if remake {
				inW, inH = f.W, f.H
				inFull[0], inFull[1] = f.Full()
				w, h = 0, 0 // an encoder is owed for this screen, whatever its size
			}
			if w == 0 {
				if time.Now().Before(calmUntil) {
					last = f
					x.count(func(s *Stats) { s.Settling++ })
					continue
				}
				x.calm.Store(false)
				ne, err := x.remake(f.W, f.H, true)
				if err != nil {
					if x.ctx.Err() == nil {
						x.pcFault.Store(true)
						x.capFault.Store(true)
					}
					x.cancel(err)
					return
				}
				enc, w, h, fresh = ne, f.W, f.H, true
				st.owe()
			}
		}
		if fw, fh := f.Full(); f.W != inW || f.H != inH || inFull != [2]int{fw, fh} {
			// A size the input loop does not have: it hears it now, before anything else.
			if n := rs.add(time.Now()); n > MaxResizesPerMinute {
				x.cancel(errTooManyResizes) // the person's doing: not a fault of this PC
				return
			}
			x.tellInput(f.W, f.H, fw, fh)
			inW, inH, inFull = f.W, f.H, [2]int{fw, fh}
		}
		if f.W != w || f.H != h {
			// The screen changed resolution: once the new size has lasted ResizeSettle, the
			// session goes on at it. Until then nothing is encoded (the old encoder cannot take it).
			if settle != [2]int{f.W, f.H} {
				settle, settleAt = [2]int{f.W, f.H}, time.Now()
			}
			if time.Since(settleAt) < ResizeSettle {
				last = f
				x.count(func(s *Stats) { s.Settling++ })
				continue
			}
			ne, err := x.resize(f.W, f.H)
			if err != nil {
				if x.ctx.Err() == nil {
					// frames went out at the old size: a lost source (held), never an encoder failure
					x.pcFault.Store(true)
					x.capFault.Store(true)
				}
				x.cancel(err)
				return
			}
			enc, w, h, fresh = ne, f.W, f.H, true
			st.owe()
		}
		settle = [2]int{}
		last = f
		t1 := time.Now()
		var ef *media.EncodedFrame
		first := false // the first picture of this encoder
		if paced() && !x.keyDue.Load() {
			if st.skip(t1) {
				x.count(func(s *Stats) { s.StillSkipped++ })
				continue
			}
			if u, ok := enc.(unchanger); ok && st.calm() {
				x.enter("encoder Unchanged", enc)
				inside = true
				ef = u.Unchanged(f.Captured)
				inside = false
				x.leave()
			}
		}
		if ef != nil {
			x.count(func(s *Stats) { s.StillSaid++ })
		} else {
			x.flight.making.Store(true) // before keyDue goes: there is no moment in which neither says so
			if !x.keyDue.Swap(false) && !fresh {
				x.flight.making.Store(false)
			}
			x.enter("encoder Encode", enc)
			inside = true
			ef, err = enc.Encode(f)
			inside = false
			x.leave()
			if ef == nil || !ef.Key {
				x.flight.making.Store(false)
			}
			first = fresh && ef != nil
			fresh = fresh && ef == nil
		}
		if err != nil {
			if x.ctx.Err() == nil { // not an error of a session that is already ending
				x.pcFault.Store(true)
				fault = trim(err.Error(), 120)
			}
			x.cancel(fmt.Errorf("encoder: %w", err))
			return
		}
		taken = true
		t2 := time.Now()
		measured := !f.Same && can.picture(t2)
		if e, ok := enc.(byCost); ok && e.Paced() && measured {
			n, ms := can.fps(shareOf(enc)), float64(can.cost.Microseconds())/1000
			x.count(func(s *Stats) { s.MoveFPS, s.CPUMsPicture = n, ms })
			if d := n - limitSaid; cfg.MoveFPS == 0 && (d >= 3 || d <= -3) && time.Since(limitAt) >= 10*time.Second {
				limitSaid, limitAt = n, t2
				x.a.logf("session %x: a new picture costs %.1f ms of processor time on %d processors: at most %.0f a second while the screen changes", x.start.Session[:4], ms, can.procs, n)
			}
		}
		if ef == nil {
			x.count(func(s *Stats) { s.EncoderNil++ })
			nothing++
			st.owe()
			continue
		}
		st.sent(t1, ef.Settled)
		pk := pz.Packets(ef)
		for _, p := range pk {
			p.SSRC, p.PayloadType = x.ssrc, x.pt
			x.cache.Put(p)
		}
		if cfg.Frames != nil && len(pk) > 0 {
			np, oldest := x.pace.Backlog(t2)
			cfg.Frames.Line("F", pk[0].Timestamp, framelog.Us(f.Captured), framelog.Us(t0), framelog.Us(t1), framelog.Us(t2), len(ef.Data), b2i(ef.Key), len(pk), np, oldest.Milliseconds())
		}
		if ef.Key {
			x.flight.pushed(pk)
			x.flight.making.Store(false)
		}
		x.pace.Push(pk, t2)
		if gave++; first {
			since = t2
		}
		if !since.IsZero() && t2.Sub(since) >= encoderProved {
			since = time.Time{}
			used(false)
		}
		em := float64(t2.Sub(t1).Microseconds()) / 1000
		encSum += em
		srcSum += float64(t1.Sub(t0).Microseconds()) / 1000
		nals, slices := 0, 0
		if ef.Codec == media.H264 {
			nals, slices = media.H264NALs(ef.Data)
		}
		x.sent.Add(1)
		if n, ok := enc.(repairer); ok && cfg.Repair {
			x.shown.add(n.Number(), t2, ef.Key)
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
