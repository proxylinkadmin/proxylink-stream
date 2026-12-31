// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// One person alone must not notice that a PC has seats (seats.go). This file was written and
// recorded before there was any code of the seats: testdata/alone.golden is what the program said then to
// the server, did to Windows and showed in the notice for the script below. The one difference allowed is the
// words "seats":5 and "lock":1 in the hello.
//
// Everything that is not the script is fixed: the random numbers (so nonces, keys, the SSRC), the service's
// clock, the UDP port. The worker's own clock runs, because the script needs 30 s with a key held and 6 s of
// silence; every step waits for its answer, so no answer depends on how fast this machine is. Left out are
// the keep-alives and the statistics, whose number and content are times, and the RTP timestamp in the list
// of screens.
//
// Record again (only with a program that has no seats): ALONE_RECORD=1 go test -run TestOnePersonAloneIsAsBefore ./streamer

import (
	"bytes"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/screens"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

const aloneGolden = "testdata/alone.golden"

type sameByte struct{}

func (sameByte) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x42
	}
	return len(p), nil
}

// tape: three logs, each in its own order.
type tape struct {
	mu   sync.Mutex
	said []string // to the server
	did  []string // to Windows
	note []string // the notice
	acks int
	st   pcctl.InputState
	n    int // input states so far
}

func (l *tape) add(to *[]string, f string, a ...any) {
	l.mu.Lock()
	*to = append(*to, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *tape) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return "== to the server\n" + strings.Join(l.said, "\n") + "\n== to Windows\n" + strings.Join(l.did, "\n") +
		"\n== the notice\n" + strings.Join(l.note, "\n") + "\n"
}

// tapeInj: Windows' input side.
type tapeInj struct {
	l    *tape
	mu   sync.Mutex
	desk string
	clip uint32
	mons int
}

func (i *tapeInj) Desktop() string { i.mu.Lock(); defer i.mu.Unlock(); return i.desk }
func (i *tapeInj) Approve(d string) error {
	if i.Desktop() != d {
		return input.ErrDesktopChanged
	}
	return nil
}
func (i *tapeInj) Key(s uint16, e, d bool) error {
	i.l.add(&i.l.did, "key %02x %v %v", s, e, d)
	if d && s == 0x2E { // C: the application copies
		i.mu.Lock()
		i.clip++
		i.mu.Unlock()
	}
	return nil
}
func (i *tapeInj) Text(u []uint16) error { i.l.add(&i.l.did, "text %x", u); return nil }
func (i *tapeInj) Move(x, y int32) error { i.l.add(&i.l.did, "move %d %d", x, y); return nil }
func (i *tapeInj) Layout() uint16        { return 0x0408 }
func (i *tapeInj) Monitors() int         { return 2 }
func (i *tapeInj) clipSeq() uint32       { i.mu.Lock(); defer i.mu.Unlock(); return i.clip }
func (i *tapeInj) Field() keyfield.Field { return keyfield.Clear }
func (i *tapeInj) setDesk(d string)      { i.mu.Lock(); i.desk = d; i.mu.Unlock() }
func (i *tapeInj) Button(b byte, d, m bool, x, y int32) error {
	i.l.add(&i.l.did, "button %d %v %v %d %d", b, d, m, x, y)
	return nil
}
func (i *tapeInj) Wheel(dy, dx int16, x, y int32) error {
	i.l.add(&i.l.did, "wheel %d %d %d %d", dy, dx, x, y)
	return nil
}
func (i *tapeInj) Geometry() (input.Rect, input.Rect, bool) {
	return input.Rect{W: 320, H: 180}, input.Rect{W: 640, H: 180}, true
}

// tapeSrc: two screens; the second can change its size, and the capture says which desktop it is on.
type tapeSrc struct {
	*twoScreens
	inj *tapeInj
}

func (s *tapeSrc) CaptureDesktop() string { return s.inj.Desktop() }

func (s *tapeSrc) smaller() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.src[2] = synth.NewSource(160, 90, 30, "video")
	s.view.W, s.view.H = 160, 90
	l := s.list()
	l[1].W, l[1].H = 160, 90
	s.view.List = l
	s.view.ListSeq++
}

// tapePlat: the service's Windows side.
type tapePlat struct{ l *tape }

func (p *tapePlat) ShowNotice(en, el, mark string) (string, error) {
	p.l.add(&p.l.note, "show %q %q %q", en, el, mark)
	return "shown", nil
}
func (p *tapePlat) EndNotice()        { p.l.add(&p.l.note, "end") }
func (p *tapePlat) NudgeNotice()      { p.l.add(&p.l.note, "nudge") }
func (p *tapePlat) SASPolicy() string { return "services" }
func (p *tapePlat) CtrlAltDel() error { p.l.add(&p.l.did, "ctrl+alt+del"); return nil }
func (p *tapePlat) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	go func() {
		_ = svcpipe.ServeHelper(r1, w2, func(u []uint16) error { p.l.add(&p.l.did, "clipboard set %x", u); return nil },
			func() ([]uint16, uint32, error) { return []uint16{'P', 'C'}, 7, nil })
		w2.Close()
	}()
	return r2, w1, func() { r1.Close(); w2.Close() }, nil
}

type noUDP struct{ net.Conn }

func (noUDP) LocalAddr() net.Addr { return &net.IPAddr{} }

type aloneRig struct {
	*prig
	l    *tape
	inj  *tapeInj
	src  *tapeSrc
	seal *input.Sealer
	quit chan struct{}
	stop chan struct{} // the PC's own end
	amu  sync.Mutex
	mute bool
	owed int
	sent uint64 // the number of the last message on "in"
}

func (r *aloneRig) alives() {
	t := time.NewTicker(pcctl.SessionAlive)
	defer t.Stop()
	for {
		select {
		case <-r.quit:
			return
		case <-t.C:
		}
		r.amu.Lock()
		if r.mute {
			r.owed++
		} else {
			_ = r.srv.Write(pcctl.TypeAlive, nil)
		}
		r.amu.Unlock()
	}
}

// silent: nothing arrives for d, then all the keep-alives of that time at once, as TCP delivers them.
func (r *aloneRig) silent(d time.Duration) {
	r.amu.Lock()
	r.mute = true
	r.amu.Unlock()
	time.Sleep(d)
	r.amu.Lock()
	for ; r.owed > 0; r.owed-- {
		_ = r.srv.Write(pcctl.TypeAlive, nil)
	}
	r.mute = false
	r.amu.Unlock()
}

func (r *aloneRig) read() {
	for {
		r.srv.SetDeadAfter(2 * time.Minute)
		typ, p, err := r.srv.Read()
		if err != nil {
			return
		}
		switch typ {
		case pcctl.TypeAlive, pcctl.TypeStats:
			continue
		case pcctl.TypeNonce:
			r.l.mu.Lock()
			copy(r.nonce[:], p[16:48])
			copy(r.box[:], p[48:80])
			r.l.mu.Unlock()
		case pcctl.TypeHello:
			p = bytes.Replace(p, []byte(`,"seats":5`), nil, 1)
			p = bytes.Replace(p, []byte(`,"lock":1`), nil, 1)
		case pcctl.TypeInputState:
			var st pcctl.InputState
			if json.Unmarshal(p, &st) != nil {
				r.t.Error("an input state that is not JSON")
			}
			if l, err := screens.ParseText(st.Out); err == nil {
				l.FirstTS = 0
				p = bytes.Replace(p, []byte(st.Out), []byte(screens.Text(l)), 1)
			}
			r.l.mu.Lock()
			r.l.st, r.l.n = st, r.l.n+1
			r.l.mu.Unlock()
		case pcctl.TypeAck:
			r.l.mu.Lock()
			r.l.acks += len(input.ParseAcks(p))
			r.l.mu.Unlock()
		}
		if len(p) > 0 && p[0] == '{' {
			r.l.add(&r.l.said, "%c %s", typ, p)
		} else {
			r.l.add(&r.l.said, "%c %x", typ, p)
		}
		if typ == pcctl.TypeStop {
			close(r.stop)
		}
	}
}

func (r *aloneRig) until(what string, d time.Duration, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		r.l.mu.Lock()
		yes := ok()
		r.l.mu.Unlock()
		if yes {
			return
		}
	}
	r.t.Fatalf("%s did not come in %v\n%s", what, d, r.l.text())
}

func (r *aloneRig) hears(typ string, n int) {
	r.t.Helper()
	r.until(fmt.Sprintf("%d x %s", n, typ), 8*time.Second, func() bool {
		c := 0
		for _, s := range r.l.said {
			if strings.HasPrefix(s, typ+" ") {
				c++
			}
		}
		return c >= n
	})
}

func (r *aloneRig) send(e input.Event) {
	r.t.Helper()
	_, msg := r.seal.Seal(e)
	if input.Channel(e.Kind) == input.ChanIn {
		r.sent++
	}
	c, err := input.CheckIngest(input.IngestKey(aloneKey), r.sess, input.Channel(e.Kind), msg)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.srv.Write(pcctl.TypeInput, c.Forward()); err != nil {
		r.t.Fatal(err)
	}
}

// do: one message and its answer (a move: that it was made).
func (r *aloneRig) do(e input.Event) {
	r.t.Helper()
	r.l.mu.Lock()
	acks, did := r.l.acks, len(r.l.did)
	r.l.mu.Unlock()
	r.send(e)
	r.until(fmt.Sprintf("the answer to %+v", e), 8*time.Second, func() bool {
		if e.Kind == input.KindMove {
			return len(r.l.did) > did
		}
		return r.l.acks > acks
	})
}

func (r *aloneRig) key(scan uint16, flags byte) {
	r.t.Helper()
	r.do(input.Event{Kind: input.KindKey, Scan: scan, Flags: flags | input.FlagDown})
	r.do(input.Event{Kind: input.KindKey, Scan: scan, Flags: flags})
}
func (r *aloneRig) down(scan uint16, flags byte) {
	r.t.Helper()
	r.do(input.Event{Kind: input.KindKey, Scan: scan, Flags: flags | input.FlagDown})
}
func (r *aloneRig) up(scan uint16, flags byte) {
	r.t.Helper()
	r.do(input.Event{Kind: input.KindKey, Scan: scan, Flags: flags})
}
func (r *aloneRig) at(kind byte, x, y uint16, e input.Event) {
	r.t.Helper()
	r.l.mu.Lock()
	e.Gen = r.l.st.Gen
	r.l.mu.Unlock()
	e.Kind, e.X, e.Y = kind, x, y
	r.do(e)
}
func (r *aloneRig) click(x, y uint16) {
	r.t.Helper()
	r.at(input.KindButton, x, y, input.Event{Button: input.BtnLeft, Down: true})
	r.at(input.KindButton, x, y, input.Event{Button: input.BtnLeft})
}

func (r *aloneRig) state(what string, ok func(pcctl.InputState) bool) {
	r.t.Helper()
	r.until(what, 8*time.Second, func() bool { return ok(r.l.st) })
}

// twice: a new generation is said, and once more a second later.
func (r *aloneRig) twice(what string, f func(), ok func(pcctl.InputState) bool) {
	r.t.Helper()
	r.l.mu.Lock()
	n := r.l.n
	r.l.mu.Unlock()
	f()
	r.until(what, 8*time.Second, func() bool { return r.l.n >= n+2 && ok(r.l.st) })
}

var aloneKey = bytes.Repeat([]byte{9}, 32)

func newAloneRig(t *testing.T) *aloneRig {
	old := crand.Reader
	crand.Reader = sameByte{}
	t.Cleanup(func() { crand.Reader = old })
	l := &tape{}
	inj := &tapeInj{l: l, desk: "Default", clip: 7}
	r := &aloneRig{l: l, inj: inj, src: &tapeSrc{newTwoScreens(), inj}, quit: make(chan struct{}), stop: make(chan struct{})}
	r.prig = newPrigWith(t, func(c *streamer.Config) {
		r1, w1 := io.Pipe()
		r2, w2 := io.Pipe()
		clock := time.Now()
		srv := &svcpipe.Server{P: &tapePlat{l}, GrantPub: c.GrantPub, Device: c.Device, Now: func() time.Time { return clock },
			Product: &svcpipe.Product{Tunnel: tunnel, KeySHA: plsg.KeySHA(plsgPub(c))}}
		go srv.Serve(r1, w2)
		t.Cleanup(func() { w1.Close(); w2.Close() })
		cl := svcpipe.NewClient(r2, w1)
		cl.Apart = true
		c.Service, c.SeatService = cl, func(n uint16) streamer.SeatService { return cl.Seat(n) }
		c.NewSource = func() (streamer.FrameSource, error) { return r.src, nil }
		c.NewEncoder = func(_ byte, e media.EncoderConfig) (media.Encoder, error) {
			return synth.NewFakeEncoder(media.VP8, e), nil
		}
		c.NewInjector = func() (input.Injector, error) { return inj, nil }
		c.SecureDesktops = []string{"Winlogon"}
		c.KeyField, c.ClipSeq = inj, inj.clipSeq
		dial := c.DialUDP
		c.DialUDP = func(a netip.AddrPort) (net.Conn, error) {
			if dial != nil {
				return dial(a)
			}
			u, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(a))
			return noUDP{u}, err
		}
	})
	r.sess = [16]byte{1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16}
	r.seal = input.NewSealer(r.sess, aloneKey)
	go r.read()
	go r.alives()
	t.Cleanup(func() { close(r.quit) })
	return r
}

func plsgPub(c *streamer.Config) []byte { return c.Priv[32:] }

func (r *aloneRig) open(f func(plsg.Fields) plsg.Fields) {
	r.t.Helper()
	st := pcctl.Start{Session: r.sess, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}
	if err := r.srv.Write(pcctl.TypeStart, st.Marshal()); err != nil {
		r.t.Fatal(err)
	}
	r.l.mu.Lock()
	n := 0
	for _, s := range r.l.said {
		if s[0] == 'H' {
			n++
		}
	}
	r.l.mu.Unlock()
	r.hears("N", n*2+1) // the first session has a start and a renewal
	r.grant(f(r.fields("screen")))
	r.hears("H", n+1)
	_ = r.srv.Write(pcctl.TypeGo, nil)
}

func TestOnePersonAloneIsAsBefore(t *testing.T) {
	r := newAloneRig(t)
	full := []string{"screen", "input", "files", "clipboard"}
	r.open(func(f plsg.Fields) plsg.Fields { f.Rights = full; return r.withSeal(f, r.box) })
	r.state("the list of screens", func(s pcctl.InputState) bool { return s.Out != "" })

	const ext, shift, altgr, ctrl = input.FlagExtended, 0x2A, 0x38, 0x1D
	// typing, with Shift and with AltGr
	r.key(0x23, 0)
	r.down(shift, 0)
	r.key(0x1E, 0)
	r.up(shift, 0)
	r.down(altgr, ext)
	r.key(0x12, 0)
	r.up(altgr, ext)
	r.do(input.Event{Kind: input.KindText, Units: []uint16{0x3B1, 0x3AC}})
	r.do(input.Event{Kind: input.KindKey, Scan: 0xFF, Flags: input.FlagDown}) // not on the list
	// a drag and the wheel
	r.at(input.KindMove, 10, 10, input.Event{})
	r.at(input.KindButton, 10, 10, input.Event{Button: input.BtnLeft, Down: true})
	r.at(input.KindMove, 50, 40, input.Event{})
	r.at(input.KindMove, 90, 80, input.Event{})
	r.at(input.KindButton, 90, 80, input.Event{Button: input.BtnLeft})
	r.at(input.KindWheel, 90, 80, input.Event{DY: -120})
	r.do(input.Event{Kind: input.KindButton, Gen: 77, Button: input.BtnLeft, Down: true}) // an old picture
	// the clipboard: put and paste, copy and get, get
	r.do(input.Event{Kind: input.KindClipPut, Units: []uint16{'h', 'i'}})
	r.down(ctrl, 0)
	r.key(0x2F, 0)
	r.down(0x2E, 0)
	copied := r.sent
	r.up(0x2E, 0)
	r.up(ctrl, 0)
	r.do(input.Event{Kind: input.KindClipGet, CopyKey: copied})
	r.do(input.Event{Kind: input.KindClipGet})
	r.do(input.Event{Kind: input.KindSAS})
	// a secure desktop comes and goes: a key in the hold, the click into it, a key
	for _, d := range []string{"Winlogon", "Default"} {
		r.inj.setDesk(d)
		r.state(d+" waits", func(s pcctl.InputState) bool { return s.Desktop == d && s.Hold == input.HoldWait })
		r.key(0x1F, 0)
		r.state(d+" asks for the click", func(s pcctl.InputState) bool { return s.Desktop == d && s.Hold == input.HoldClick })
		r.key(0x1F, 0)
		r.click(20, 20)
		r.state(d+" is open", func(s pcctl.InputState) bool { return s.Desktop == d && s.Hold == "" })
		r.key(0x20, 0)
	}
	// another screen, then another size of it
	r.twice("the second screen", func() { r.do(input.Event{Kind: input.KindOutput, Output: 2}) }, func(s pcctl.InputState) bool { return s.Gen == 4 })
	r.click(30, 30)
	r.twice("the other size", r.src.smaller, func(s pcctl.InputState) bool { return s.W == 160 })
	time.Sleep(200 * time.Millisecond)
	// a renewal
	_ = r.srv.Write(pcctl.TypeRenew, nil)
	r.hears("N", 2)
	f := r.fields(full...)
	f.Kind = "renew"
	r.grant(f)
	r.key(0x24, 0)
	// 30 s with a key held: the PC lets it go
	r.l.mu.Lock()
	a := r.l.acks
	r.l.mu.Unlock()
	r.send(input.Event{Kind: input.KindKey, Scan: 0x25, Flags: input.FlagDown})
	r.until("the release after 30 s", 35*time.Second, func() bool { return r.l.acks >= a+2 })
	r.up(0x25, 0)
	// 6 s of silence with a key held
	r.down(shift, 0)
	r.silent(6 * time.Second)
	time.Sleep(4 * time.Second)
	r.up(shift, 0)
	r.key(0x26, 0)
	r.down(shift, 0)
	// the end, with a key held
	_ = r.srv.Write(pcctl.TypeStop, pcctl.StopPayload(false, "closed"))
	r.until("the notice's end", 8*time.Second, func() bool { return len(r.l.note) > 0 && r.l.note[len(r.l.note)-1] == "end" })

	// a second session on the same connection that only watches, and that the PC ends itself
	r.sess[0]++
	r.open(func(f plsg.Fields) plsg.Fields { f.Valid = 2; return f })
	select {
	case <-r.stop:
	case <-time.After(8 * time.Second):
		t.Fatal("the grant ran out and the PC did not say its end")
	}

	got := r.l.text()
	if os.Getenv("ALONE_RECORD") != "" {
		if err := os.WriteFile(aloneGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(aloneGolden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(g) || i < len(w); i++ {
			var a, b string
			if i < len(g) {
				a = g[i]
			}
			if i < len(w) {
				b = w[i]
			}
			if a != b {
				t.Fatalf("line %d differs from before\nnow:    %s\nbefore: %s", i+1, a, b)
			}
		}
	}
}
