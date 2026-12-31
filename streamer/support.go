// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/pcstatus"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// Support (non-nil in Config): this worker belongs to the temporary service of ONE Remote Support
// session (package supportsvc). What differs from a managed PC, all of it here or asked from here:
//
//   - every grant is a PLSS2 text (package plss); a managed PC's grant is refused;
//   - the screen, the mouse and the keyboard, and files only when the service gave this worker a files
//     pipe (Config.Files) and the grant names them. The clipboard only when the grant names it: whether the
//     person agreed to it is the service's to know, and it refuses such a grant before the window opens;
//   - one of the PC's monitors at a time, the main one first, as a managed PC (screens.go, support_screens.go). Our
//     server asks for another one only where it offered the choice;
//   - it is pinned to ONE screen (svcpipe.Pin): a Windows session, and who is signed in there or that nobody is. Before
//     every input and around every picture that is asked for, and while it is anything else nothing is applied and no picture goes
//     out. The service ends this worker as well and starts the next one, for whoever has the screen then; this check does not
//     wait for it;
//   - the redial rule is the caller's (Redial), never backoff.go's;
//   - the service hears how the connection stands and why the worker stopped (Link).
type Support struct {
	ID      int64         // the support session's id
	Session uint32        // the Windows session it is pinned to
	Console func() uint32 // the active console session now
	// Shown: is what this worker is pinned to in front of a person now? nil: it is when the session has the console.
	Shown func() bool
	// Whose, Person: whose screen that is, for the hello (pcctl.WhoseFirst ...).
	Whose  string
	Person int
	// Redial: the wait after a dial that failed or a connection that ended.
	Redial func() time.Duration
	// Link: svcpipe's link word whenever it changed, until it is taken (an error: said again).
	Link func(word byte) error
	// OnLetGo: takes Agent.LetGo, which the service asks for before it ends this worker by force.
	OnLetGo func(letGo func())
	// OnOver: takes Agent.Over, which the service asks for when no tool is there to say the end.
	OnOver func(over func(why string))
}

// SupportDialTimeout: a dial is given up after this. Our server drops the packets of a PC it was not
// told about yet, so the first dials hear nothing at all.
const SupportDialTimeout = 3 * time.Second

// SupportDeviceID: the device id of a support session in the handshake.
func SupportDeviceID(id int64) string { return "s" + strconv.FormatInt(id, 10) }

// Over tells the server that the support session is over, and why. It stays on the connection that is up: without one
// nobody hears it.
func (a *Agent) Over(why string) {
	cc := a.line.Load()
	if cc == nil {
		return
	}
	if err := cc.Write(pcctl.TypeStop, pcctl.OverPayload(why)); err != nil {
		a.logf("the end of the support session could not be said to the server: %v", err)
	}
}

// ErrConsoleMoved: the console shows another Windows session than the one this worker is pinned to.
var ErrConsoleMoved = errors.New("another Windows session has the console")

// ofProduct: the server is the product's ingest (a managed PC or a support session), not the
// tests' relay.
func (c *Config) ofProduct() bool { return c.Product != nil || c.Support != nil }

func (c *Config) setSupport() error {
	s := c.Support
	if s == nil {
		return nil
	}
	if c.Product != nil {
		return errors.New("streamer: a managed PC and a support session in one worker")
	}
	if s.ID <= 0 || c.Device != SupportDeviceID(s.ID) {
		return errors.New("streamer: a support worker's device id is s<support id>")
	}
	if s.Console == nil || s.Redial == nil || s.Link == nil {
		return errors.New("streamer: a support worker needs the console, the redial rule and the link to its service")
	}
	c.OnSession = nil
	if c.Files == nil {
		c.FilesDesktop = nil
	}
	c.NoticeOptional = false
	if c.Dial == nil {
		c.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: SupportDialTimeout}
			return d.DialContext(ctx, "tcp4", addr)
		}
	}
	here := func() bool { return s.Console() == s.Session }
	if s.Shown != nil {
		here = s.Shown
	}
	c.HasConsole = here
	if open := c.NewSource; open != nil {
		c.NewSource = func() (FrameSource, error) {
			if !here() {
				return nil, ErrConsoleMoved
			}
			src, err := open()
			if err != nil {
				return nil, err
			}
			return pinned(src, here), nil
		}
	}
	if open := c.NewInjector; open != nil {
		c.NewInjector = func() (input.Injector, error) {
			inj, err := open()
			if err != nil {
				return nil, err
			}
			p := pinnedInjector{inj: inj, here: here}
			if at, ok := inj.(interface{ Pointer() (x, y int32, ok bool) }); ok {
				p.hand = input.NewHand(at.Pointer)
				if logf := c.Logf; logf != nil {
					p.hand.OnHold(func(held uint64) {
						logf("input: the person at the PC moves the mouse: the technician's movements and wheel wait (%d were dropped before; said once a minute at most)", held)
					})
				}
			}
			return p, nil
		}
	}
	return nil
}

// verifySupport: verify's branch for a support session.
func (a *Agent) verifySupport(pd *pending, wire []byte, want grant.Kind) (checked, error) {
	g, err := plss.Verify(a.cfg.GrantPub, wire, plss.Expect{Support: a.cfg.Support.ID, KeySHA: plsg.KeySHA(a.cfg.Priv.Public().(ed25519.PublicKey)),
		Session: pd.start.Session, Nonce: pd.nonce, Box: pd.boxP, Kind: want, IssuedAt: pd.at, Now: time.Now()})
	if err == nil && want == grant.Start && g.Rights.Has(grant.Files) && a.cfg.Files == nil {
		err = svcpipe.ErrFilesNotAgreed // a renew that names them ends the window alone (renewed)
	}
	switch {
	case errors.Is(err, plss.ErrExpired):
		a.link.set(svcpipe.LinkRanOut, true)
	case err != nil:
		a.link.set(svcpipe.LinkRefused, true)
	}
	if err != nil {
		return checked{}, err
	}
	return checked{Rights: g.Rights, expiry: g.Expiry,
		open: func(b *ecdh.PrivateKey) ([]byte, error) { return plss.OpenKey(g, b) }}, nil
}

// supportEnded: a session's grant ran out. It counts only while the server is really there: a line
// that went silent is a lost connection, which has its own time.
func (x *sess) supportEnded(err error) {
	if x.a.cfg.Support != nil && errors.Is(err, ErrGrantRanOut) && x.a.connected.Load() && !x.line.silent(time.Now()) {
		x.a.link.set(svcpipe.LinkRanOut, true)
	}
}

// runSupport: Run for a support session. One plain rule and no memory: dial, serve, wait, dial.
func (a *Agent) runSupport(ctx context.Context) error {
	go a.link.run(ctx, a.cfg.Support.Link)
	for ctx.Err() == nil {
		up, _, _, err := a.once(ctx)
		if ctx.Err() != nil {
			return nil
		}
		wait := a.cfg.Support.Redial()
		a.logf("control connection: %v (was up %s); next dial in %s", err, up.Round(time.Millisecond), wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
	return nil
}

// LetGo stops the picture at once, releases every key and mouse button the technician holds down on this
// PC, by the same Stop of the applier as at a session's end, and returns when that is done. From then on
// no picture leaves and nothing more is typed or clicked by this worker, in no session. It does not wait
// for the capture or the network. The session itself stays until the service ends the worker: the answer
// of a rename or a delete that still runs goes out over it.
func (a *Agent) LetGo() {
	a.dark.Store(true)
	<-a.holds.letGo()
}

// holders: the input loops that may hold something down. asked is nil on a managed PC, where nobody asks.
type holders struct {
	mu    sync.Mutex
	n     int
	asked chan struct{} // closed: let go
	none  chan struct{} // closed: asked, and nobody holds anything
}

func (h *holders) init() { h.asked, h.none = make(chan struct{}), make(chan struct{}) }

func (h *holders) isAsked() bool {
	select {
	case <-h.asked:
		return true
	default:
		return false
	}
}

// enter: a loop begins. ok=false: it must not press anything any more.
func (h *holders) enter() (asked <-chan struct{}, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.isAsked() {
		return nil, false
	}
	h.n++
	return h.asked, true
}

// leave: the loop let go of everything for good. Once for each enter that was ok.
func (h *holders) leave() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.n--; h.n == 0 && h.isAsked() {
		close(h.none)
	}
}

func (h *holders) letGo() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.isAsked() {
		close(h.asked)
		if h.n == 0 {
			close(h.none)
		}
	}
	return h.none
}

// linkState is the link word and the one goroutine that says it. Setting it never waits.
type linkState struct {
	mu   sync.Mutex
	word byte
	poke chan struct{}
}

func (l *linkState) set(bit byte, on bool) {
	l.mu.Lock()
	was := l.word
	if on {
		l.word |= bit
	} else {
		l.word &^= bit
	}
	changed := was != l.word
	l.mu.Unlock()
	if changed && l.poke != nil {
		select {
		case l.poke <- struct{}{}:
		default:
		}
	}
}

func (l *linkState) now() byte { l.mu.Lock(); defer l.mu.Unlock(); return l.word }

func (l *linkState) run(ctx context.Context, say func(byte) error) {
	said := byte(0)
	for {
		w := l.now()
		var again <-chan time.Time
		if w != said {
			if say(w) == nil {
				said = w
				continue // it may have changed while it was said
			}
			again = time.After(time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-l.poke:
		case <-again:
		}
	}
}

// pinnedSource: the pictures of the pinned session only.
type pinnedSource struct {
	src  FrameSource
	here func() bool
}

func (p pinnedSource) Name() string     { return p.src.Name() }
func (p pinnedSource) Size() (w, h int) { return p.src.Size() }
func (p pinnedSource) Close() error     { return p.src.Close() }

func (p pinnedSource) Next(timeout time.Duration) (*media.Frame, error) {
	if !p.here() {
		return nil, ErrConsoleMoved
	}
	f, err := p.src.Next(timeout)
	if !p.here() { // also a "nothing new", which would send the last picture again
		return nil, ErrConsoleMoved
	}
	return f, err
}

// Ending: the real source hears that the session is ending.
func (p pinnedSource) Ending() {
	if e, ok := p.src.(ender); ok {
		e.Ending()
	}
}

// Doing: what the watchdog asks of the real source.
func (p pinnedSource) Doing() (string, time.Time) { return doing.Of(p.src) }

// pinnedNamedSource: ... of a source that can name the desktop it captures.
type pinnedNamedSource struct {
	pinnedSource
	desktopNamer
}

// pinnedInjector: every single input asks for the console session first. Key-ups too: what is held
// when the console moves away stays in a session nobody streams any more, and the worker ends with it. For
// the same reason the service does not ask for LetGo then.
//
// hand: while the person at the PC moves the mouse, the technician's moves and turns of the wheel are dropped, so
// that End session is easier to reach (input.Hand). Only in a support session: a managed PC's bar has no button.
type pinnedInjector struct {
	inj  input.Injector
	here func() bool
	hand *input.Hand // nil: this injector cannot say where the pointer is
}

// pointer sends one event of the mouse, by the rule of the person's hand.
//
// move: it is held while the person has the pointer.
func (p pinnedInjector) pointer(move bool, f func() error) error {
	return p.do(func() error {
		switch {
		case p.hand == nil:
			return f()
		case move:
			return p.hand.Move(f)
		}
		return p.hand.Other(f)
	})
}

func (p pinnedInjector) do(f func() error) error {
	if !p.here() {
		return ErrConsoleMoved
	}
	return f()
}

// Desktop: "" is "no input" to the applier.
func (p pinnedInjector) Desktop() string {
	if !p.here() {
		return ""
	}
	return p.inj.Desktop()
}

func (p pinnedInjector) Approve(desk string) error {
	return p.do(func() error { return p.inj.Approve(desk) })
}
func (p pinnedInjector) Key(scan uint16, ext, down bool) error {
	return p.do(func() error { return p.inj.Key(scan, ext, down) })
}
func (p pinnedInjector) Text(units []uint16) error {
	return p.do(func() error { return p.inj.Text(units) })
}
func (p pinnedInjector) Move(nx, ny int32) error {
	return p.pointer(true, func() error { return p.inj.Move(nx, ny) })
}
func (p pinnedInjector) Button(b byte, down, move bool, nx, ny int32) error {
	return p.pointer(false, func() error { return p.inj.Button(b, down, move, nx, ny) })
}
func (p pinnedInjector) Wheel(dy, dx int16, nx, ny int32) error {
	return p.pointer(true, func() error { return p.inj.Wheel(dy, dx, nx, ny) })
}
func (p pinnedInjector) Geometry() (out, virt input.Rect, ok bool) { return p.inj.Geometry() }
func (p pinnedInjector) ScreenGeometry() (out, virt input.Rect, monitors int, ok bool) {
	if g, is := p.inj.(interface {
		ScreenGeometry() (out, virt input.Rect, monitors int, ok bool)
	}); is {
		return g.ScreenGeometry()
	}
	out, virt, ok = p.inj.Geometry()
	return out, virt, -1, ok // -1: it cannot count monitors
}
func (p pinnedInjector) Layout() uint16 { return p.inj.Layout() }
func (p pinnedInjector) WaitsUntil(over, letGo func() bool) {
	if w, ok := p.inj.(input.Waiter); ok {
		w.WaitsUntil(over, letGo) // over asks for the console too (inputLoop)
	}
}
func (p pinnedInjector) Close() {
	if p.hand != nil {
		p.hand.Close()
	}
	if c, ok := p.inj.(interface{ Close() }); ok {
		c.Close()
	}
}

// readySaid: a status word went out on the connection.
func (a *Agent) readySaid(word []byte) {
	if a.cfg.Support == nil {
		return
	}
	if w, ok := pcstatus.Parse(word); ok && w.Ready {
		a.link.set(svcpipe.LinkReady, true)
	}
}
