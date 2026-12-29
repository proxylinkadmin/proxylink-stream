// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer_test

// Several people on one picture: the worker with the real service behind it, and a
// server that speaks the wire of pcctl/seat.go.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/keyfield"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/synth"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// crowdPlat: the service's Windows side, with a notice for several people.
type crowdPlat struct {
	*tapePlat
	mu    sync.Mutex
	fails bool
	first bool // ... already for the first one
}

func (p *crowdPlat) ShowNotice(en, el, mark string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.first {
		return "", errors.New("no")
	}
	return p.tapePlat.ShowNotice(en, el, mark)
}

func (p *crowdPlat) ChangeNotice(n svcpipe.Notice) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fails {
		return "", errors.New("no")
	}
	p.l.add(&p.l.note, "change %s", n.EN)
	return "shown", nil
}

// spySeat: the service's side of a seat, with the files calls written down.
type spySeat struct {
	*svcpipe.SeatClient
	n uint16
	l *tape
}

func (s spySeat) Files(on bool) input.Result {
	r := s.SeatClient.Files(on)
	s.l.add(&s.l.note, "files %d %v %s", s.n, on, r)
	return r
}

type noFiles struct{}

func (noFiles) Ask(byte, []byte) (xfer.Result, []byte) { return 0, nil }

// slowField: what has the focus, asked before every key.
type slowField struct{ d time.Duration }

func (f slowField) Field() keyfield.Field { time.Sleep(f.d); return keyfield.Clear }

// person: one of them, as the server and their page see it.
type person struct {
	r      *crowdRig
	n      uint16
	tagged bool
	sess   [16]byte
	key    []byte
	who    string
	rights []string
	seal   *input.Sealer
	sent   uint64
	// under r.l.mu:
	nonces  int
	nonce   [32]byte
	box     [32]byte
	order   string // the types of what the PC said, in order
	hello   *pcctl.Hello
	st      pcctl.InputState
	acks    map[uint64]input.Ack
	seqs    []uint64
	clips   int
	refused string
	ended   []string
}

type crowdRig struct {
	*prig
	l    *tape
	inj  *tapeInj
	src  *tapeSrc
	plat *crowdPlat
	all  map[uint16]*person // under l.mu
	quit chan struct{}
	last uint16
}

func newCrowd(t *testing.T, change func(*streamer.Config)) *crowdRig {
	t.Parallel()
	return newCrowdNow(t, change)
}

func newCrowdNow(t *testing.T, change func(*streamer.Config)) *crowdRig {
	l := &tape{}
	inj := &tapeInj{l: l, desk: "Default", clip: 7}
	r := &crowdRig{l: l, inj: inj, src: &tapeSrc{newTwoScreens(), inj}, plat: &crowdPlat{tapePlat: &tapePlat{l}}, all: map[uint16]*person{}, quit: make(chan struct{})}
	r.prig = newPrigWith(t, func(c *streamer.Config) {
		r1, w1 := io.Pipe()
		r2, w2 := io.Pipe()
		srv := &svcpipe.Server{P: r.plat, GrantPub: c.GrantPub, Device: c.Device, Now: time.Now,
			Product: &svcpipe.Product{Tunnel: tunnel, KeySHA: plsg.KeySHA(plsgPub(c))}}
		go srv.Serve(r1, w2)
		t.Cleanup(func() { w1.Close(); w2.Close() })
		cl := svcpipe.NewClient(r2, w1)
		cl.Apart = true
		c.Service, c.SeatService = cl, func(n uint16) streamer.SeatService { return spySeat{cl.Seat(n), n, l} }
		c.Files = noFiles{}
		c.NewSource = func() (streamer.FrameSource, error) { r.sources.Add(1); return r.src, nil }
		c.NewEncoder = func(_ byte, e media.EncoderConfig) (media.Encoder, error) {
			return synth.NewFakeEncoder(media.VP8, e), nil
		}
		c.NewInjector = func() (input.Injector, error) { l.add(&l.note, "injector"); return inj, nil }
		c.SecureDesktops = []string{"Winlogon"}
		c.KeyField, c.ClipSeq = inj, inj.clipSeq
		if change != nil {
			change(c)
		}
	})
	go r.read()
	go func() {
		k := time.NewTicker(pcctl.SessionAlive)
		defer k.Stop()
		for {
			select {
			case <-r.quit:
				return
			case <-k.C:
				_ = r.srv.Write(pcctl.TypeAlive, nil)
			}
		}
	}()
	t.Cleanup(func() { close(r.quit) })
	return r
}

func (r *crowdRig) read() {
	for {
		r.srv.SetDeadAfter(time.Minute)
		typ, p, err := r.srv.Read()
		if err != nil {
			return
		}
		n := uint16(0)
		tagged := typ == pcctl.TypeSeat
		if tagged {
			var ok bool
			if n, typ, p, ok = pcctl.ParseSeat(p); !ok {
				r.t.Error("a short seat message")
			}
		} else if typ == pcctl.TypeAlive || typ == pcctl.TypeStats {
			continue
		}
		r.l.mu.Lock()
		who := r.all[n]
		if who == nil {
			r.l.mu.Unlock()
			r.t.Errorf("a message %q for seat %d, which nobody asked for", typ, n)
			continue
		}
		who.order += string(typ)
		switch typ {
		case pcctl.TypeNonce:
			copy(who.nonce[:], p[16:48])
			copy(who.box[:], p[48:80])
			who.nonces++
		case pcctl.TypeHello:
			who.hello = &pcctl.Hello{}
			_ = json.Unmarshal(p, who.hello)
		case pcctl.TypeInputState:
			who.st = pcctl.InputState{}
			_ = json.Unmarshal(p, &who.st)
		case pcctl.TypeAck:
			for _, a := range input.ParseAcks(p) {
				if a.Ch == input.ChanIn {
					who.acks[a.Seq] = a
					who.seqs = append(who.seqs, a.Seq)
				}
			}
		case pcctl.TypeClipText:
			who.clips++
		case pcctl.TypeRefused:
			who.refused = string(p)
		case pcctl.TypeStop:
			_, why := pcctl.ParseStop(p)
			who.ended = append(who.ended, fmt.Sprintf("%v %s%s", tagged, p[:1], why))
		}
		r.l.mu.Unlock()
	}
}

func (r *crowdRig) until(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		r.l.mu.Lock()
		yes := ok()
		r.l.mu.Unlock()
		if yes {
			return
		}
	}
	r.t.Fatalf("%s: did not come\n%s", what, r.l.text())
}

func (r *crowdRig) did() []string {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	return append([]string(nil), r.l.did...)
}

func (r *crowdRig) noted(s string) bool {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	for _, n := range r.l.note {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// somebody: who is not on the PC yet. n = 0 for the first one.
func (r *crowdRig) somebody(n uint16, rights string) *person {
	p := &person{r: r, n: n, tagged: n > 0, who: fmt.Sprintf("Person%d", n), rights: strings.Split(rights, ","), key: bytes.Repeat([]byte{byte(n) + 1}, 32), acks: map[uint64]input.Ack{}}
	_, _ = rand.Read(p.sess[:])
	p.sess[6] = p.sess[6]&0x0f | 0x40
	p.sess[8] = p.sess[8]&0x3f | 0x80
	p.seal = input.NewSealer(p.sess, p.key)
	r.l.mu.Lock()
	r.all[n] = p
	r.l.mu.Unlock()
	return p
}

func (p *person) say(typ byte, b []byte) {
	p.r.t.Helper()
	if p.tagged {
		b, typ = pcctl.Seat(p.n, typ, b), pcctl.TypeSeat
	}
	if err := p.r.srv.Write(typ, b); err != nil {
		p.r.t.Fatal(err)
	}
}

// tag: a message that exists only wrapped, also for the first person.
func (p *person) tag(typ byte, b []byte) {
	p.r.t.Helper()
	if err := p.r.srv.Write(pcctl.TypeSeat, pcctl.Seat(p.n, typ, b)); err != nil {
		p.r.t.Fatal(err)
	}
}

// now: what this one has seen so far. The reader goes on writing it.
func (p *person) now() person {
	p.r.l.mu.Lock()
	defer p.r.l.mu.Unlock()
	c := *p
	c.acks, c.seqs, c.ended = maps.Clone(p.acks), slices.Clone(p.seqs), slices.Clone(p.ended)
	return c
}

func (p *person) has(what string, ok func() bool) {
	p.r.t.Helper()
	p.r.until(fmt.Sprintf("seat %d: %s", p.n, what), ok)
}

func (p *person) askSeat() {
	p.r.t.Helper()
	p.say(pcctl.TypeStart, pcctl.Start{Session: p.sess, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}.Marshal())
	p.has("a nonce", func() bool { return p.nonces > 0 })
}

func (p *person) fields(kind string) plsg.Fields {
	p.r.l.mu.Lock()
	defer p.r.l.mu.Unlock()
	f := p.r.prig.fields(p.rights...)
	f.Session, f.Nonce, f.Box, f.Kind, f.Who = plsg.UUID(p.sess), p.nonce, p.box, kind, p.who
	return f
}

func (p *person) grant(change func(*plsg.Fields)) {
	p.r.t.Helper()
	f := p.fields("start")
	if len(p.rights) > 1 && p.rights[1] == "input" {
		sb, sl, err := inputkey.Seal(f.Box, p.sess, p.key)
		if err != nil {
			p.r.t.Fatal(err)
		}
		f.SBox, f.Sealed = &sb, sl[:]
	}
	if change != nil {
		change(&f)
	}
	p.say(pcctl.TypeGrant, plsg.Sign(p.r.gkey, plsg.Message(f)))
}

func (p *person) renew(change func(*plsg.Fields)) {
	p.r.t.Helper()
	p.r.l.mu.Lock()
	n := p.nonces
	p.r.l.mu.Unlock()
	p.say(pcctl.TypeRenew, nil)
	p.has("a nonce to renew", func() bool { return p.nonces > n })
	f := p.fields("renew")
	if change != nil {
		change(&f)
	}
	p.say(pcctl.TypeGrant, plsg.Sign(p.r.gkey, plsg.Message(f)))
}

// comes: a seat from its start to the go.
func (r *crowdRig) comes(n uint16, rights string) *person {
	r.t.Helper()
	p := r.somebody(n, rights)
	p.askSeat()
	p.grant(nil)
	p.has("a hello", func() bool { return p.hello != nil })
	p.say(pcctl.TypeGo, nil)
	return p
}

func (p *person) send(e input.Event) uint64 {
	p.r.t.Helper()
	_, msg := p.seal.Seal(e)
	if input.Channel(e.Kind) == input.ChanIn {
		p.sent++
	}
	c, err := input.CheckIngest(input.IngestKey(p.key), p.sess, input.Channel(e.Kind), msg)
	if err != nil {
		p.r.t.Fatal(err)
	}
	p.say(pcctl.TypeInput, c.Forward())
	return p.sent
}

func (p *person) answer(e input.Event) input.Result {
	p.r.t.Helper()
	n := p.send(e)
	p.has(fmt.Sprintf("the answer to %+v", e), func() bool { _, ok := p.acks[n]; return ok })
	p.r.l.mu.Lock()
	defer p.r.l.mu.Unlock()
	res := result(p.acks[n])
	return res
}

func (p *person) must(want input.Result, e input.Event) {
	p.r.t.Helper()
	if got := p.answer(e); got != want {
		p.r.t.Fatalf("seat %d: %+v is answered %s, want %s\n%s", p.n, e, got, want, p.r.l.text())
	}
}

func key(scan uint16, down bool) input.Event {
	e := input.Event{Kind: input.KindKey, Scan: scan}
	if down {
		e.Flags = input.FlagDown
	}
	return e
}

func result(a input.Ack) input.Result { a, _ = keyfield.Split(a); return a.Result }

// types: the other one goes on: a letter goes in and its key-up arrives.
func (p *person) types(scan uint16) {
	p.r.t.Helper()
	p.must(input.Applied, key(scan, true))
	p.must(input.Applied, key(scan, false))
	did := strings.Join(p.r.did(), "\n")
	if !strings.Contains(did, fmt.Sprintf("key %02x false true", scan)) || !strings.Contains(did, fmt.Sprintf("key %02x false false", scan)) {
		p.r.t.Fatalf("seat %d's letter did not reach Windows\n%s", p.n, did)
	}
}

func (p *person) at(kind byte, down bool) input.Event {
	p.r.l.mu.Lock()
	defer p.r.l.mu.Unlock()
	return input.Event{Kind: kind, Gen: p.st.Gen, X: 100, Y: 80, Button: input.BtnLeft, Down: down}
}

func (r *crowdRig) running(what string) {
	r.t.Helper()
	if !r.agent.InSession() {
		r.t.Fatalf("%s: the picture has ended", what)
	}
}

const scA, scB, scCtrl = 0x1E, 0x30, 0x1D

const member = "screen,input,files,clipboard"

// ---- coming in, the order ----

func TestSeatsOneMoreComesIn(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, member)
	if a.now().hello.Seats != pcctl.MaxSeats {
		t.Fatalf("the hello offers %d seats", a.now().hello.Seats)
	}
	a.types(scA)
	b := r.somebody(1, "screen,input")
	b.askSeat()
	b.grant(nil)
	b.has("a hello and a state", func() bool { return b.hello != nil && b.st.W != 0 })
	if !strings.HasPrefix(b.now().order, "NHi") {
		t.Fatalf("the PC said %q to who joins", b.now().order)
	}
	h, g := *b.hello, *a.hello
	if h.Codec != g.Codec || h.SSRC != g.SSRC || h.W != 320 || h.H != 180 || h.Gen != 1 || h.Notice != "shown" || h.Outputs != 1 || h.Seats != 0 {
		t.Fatalf("hello %+v beside %+v", h, g)
	}
	if !r.noted("change ") || !r.noted("Person1") {
		t.Fatal("the notice does not name who joined")
	}
	b.must(input.Stopped, key(scB, true)) // before the go
	b.say(pcctl.TypeGo, nil)
	b.types(scB)
	a.types(scA)
	if a.now().order[:3] != "NHi" || strings.Contains(a.now().order, "E") || r.sources.Load() != 1 {
		t.Fatalf("the first one heard %q, %d sources", a.now().order, r.sources.Load())
	}
}

func TestSeatsNoGoNoSeat(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen,input")
	b := r.somebody(1, "screen,input")
	b.askSeat()
	b.grant(nil)
	b.has("its end", func() bool { return len(b.ended) == 1 })
	a.types(scA)
}

func TestSeatsNoticeFailsForWhoJoins(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen,input")
	r.plat.mu.Lock()
	r.plat.fails = true
	r.plat.mu.Unlock()
	b := r.somebody(1, "screen,input")
	b.askSeat()
	b.grant(nil)
	b.has("a refusal", func() bool { return strings.Contains(b.refused, "notice") })
	if b.now().hello != nil || r.noted("end") {
		t.Fatal("it was let in, or the old notice went")
	}
	a.types(scA)
}

// lateSeat: the service registers this person, but its answer comes after the worker's wait for it.
type lateSeat struct{ streamer.SeatService }

func (s lateSeat) SessionStart(n [grant.NonceLen]byte, box [grant.BoxLen]byte, dev string, wire []byte) string {
	_ = s.SeatService.SessionStart(n, box, dev, wire)
	return "failed"
}

// Who was refused because the service answered too late is taken off there too, and the
// notice names them no longer.
func TestSeatsWhoTheServiceAnsweredTooLateIsTakenOff(t *testing.T) {
	r := newCrowd(t, func(c *streamer.Config) {
		real := c.SeatService
		c.SeatService = func(n uint16) streamer.SeatService { return lateSeat{real(n)} }
	})
	a := r.comes(0, "screen,input")
	b := r.somebody(1, "screen,input")
	b.askSeat()
	b.grant(nil)
	b.has("a refusal", func() bool { return strings.Contains(b.refused, "notice") })
	r.until("a notice without them", func() bool {
		var with, after bool
		for _, n := range r.l.note {
			if strings.HasPrefix(n, "change ") {
				named := strings.Contains(n, b.who)
				with, after = with || named, with && !named
			}
		}
		return after
	})
	a.types(scA)
}

// ---- one person's fault is their own ----

func TestSeatsARenewalThatFailsEndsOneSeat(t *testing.T) {
	for i, bad := range []func(*plsg.Fields){
		func(f *plsg.Fields) { f.Nonce[0]++ },
		func(f *plsg.Fields) { f.Rights = []string{"screen"} },
	} {
		for _, first := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d first=%v", i, first), func(t *testing.T) {
				r := newCrowd(t, nil)
				a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
				a.types(scA)
				b.types(scB)
				if first {
					a, b = b, a
				}
				b.must(input.Applied, key(scCtrl, true))
				b.renew(bad)
				b.has("its end", func() bool { return len(b.ended) == 1 })
				if !strings.HasPrefix(b.now().ended[0], "true ") {
					t.Fatalf("the end is not said for one seat: %q", b.now().ended[0])
				}
				if !strings.Contains(strings.Join(r.did(), "\n"), "key 1d false false") {
					t.Fatal("its Ctrl stays down")
				}
				a.renew(nil)
				a.types(scA)
				r.running("one renewal failed")
			})
		}
	}
}

func TestSeatsAStartTakesNothingFromTheOthers(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, member)
	a.must(input.Applied, input.Event{Kind: input.KindClipPut, Units: []uint16{'h'}})
	r.comes(1, "screen,input")
	a.must(input.Applied, input.Event{Kind: input.KindClipPut, Units: []uint16{'i'}})
	a.must(input.Applied, input.Event{Kind: input.KindClipGet})
	if a.now().clips != 1 || r.noted("end") || !r.noted("Maria") && !r.noted("Person0") {
		t.Fatalf("clips %d\n%s", a.now().clips, r.l.text())
	}
	r.until("files", func() bool {
		s := r.agent.LastStats()
		return s != nil && s.Files != nil && s.Files.Ended == 0 && s.Files.Dials == 1
	})
}

func TestSeatsTwoRenewalsAtOnce(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	c := r.comes(2, "screen,input")
	for i := 0; i < 5; i++ {
		all := []*person{a, b, c}
		for _, p := range all {
			p.say(pcctl.TypeRenew, nil)
		}
		for _, p := range all {
			p.has("a nonce", func() bool { return p.nonces == 2+i })
		}
		for _, p := range []*person{c, a, b} {
			p.say(pcctl.TypeGrant, plsg.Sign(r.gkey, plsg.Message(p.fields("renew"))))
		}
	}
	a.types(scA)
	b.types(scB)
	c.types(scA)
	if n := r.agent.C.GrantRefused.Load(); n != 0 {
		t.Fatalf("%d grants refused", n)
	}
}

func TestSeatsFiftyNonces(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	for i := 0; i < 50; i++ {
		b.say(pcctl.TypeRenew, nil)
	}
	b.has("a nonce", func() bool { return b.nonces > 1 })
	a.renew(nil)
	a.types(scA)
	if n := r.agent.C.GrantRefused.Load(); n != 0 {
		t.Fatalf("%d grants refused", n)
	}
}

func TestSeatsReleaseAndLetGo(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	for _, p := range []*person{b, a} {
		p.must(input.Applied, key(scCtrl, true))
		n := len(r.did())
		p.tag(pcctl.SeatLetGo, nil)
		r.until("Ctrl up", func() bool { return len(r.l.did) > n && r.l.did[n] == "key 1d false false" })
		p.types(scA) // it goes on
	}
	b.must(input.Applied, key(scCtrl, true))
	n := len(r.did())
	b.say(pcctl.TypeRelease, nil)
	r.until("Ctrl up", func() bool { return len(r.l.did) > n && r.l.did[n] == "key 1d false false" })
	b.must(input.Stopped, key(scB, true)) // never again
	a.types(scA)
	// the first one's, untagged, closes the first one only
	c := r.comes(2, "screen,input")
	a.say(pcctl.TypeRelease, nil)
	a.must(input.Stopped, key(scB, true))
	c.types(scB)
}

// ---- numbers ----

func TestSeatsNumbersRiseForEver(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen,input")
	b := r.comes(3, "screen,input")
	refused := func(n uint16, id [16]byte) {
		t.Helper()
		p := r.somebody(n, "screen,input")
		p.sess = id
		p.say(pcctl.TypeStart, pcctl.Start{Session: id, MediaPort: 9}.Marshal())
		p.has("a refusal", func() bool { return p.refused != "" })
	}
	var fresh [16]byte
	fresh[0] = 1
	refused(2, fresh)
	b.tag(pcctl.TypeStop, []byte("bye"))
	b.has("its end", func() bool { return len(b.ended) == 1 })
	refused(3, fresh)
	refused(4, a.sess)
	refused(5, b.sess)
	// a new picture on the same connection
	a.say(pcctl.TypeStop, []byte("over"))
	for r.agent.InSession() {
		time.Sleep(time.Millisecond)
	}
	r.comes(0, "screen,input")
	refused(5, fresh)
	refused(1, fresh)
	c := r.comes(6, "screen,input")
	c.types(scA)
}

func TestSeatsSixthIsRefused(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen,input")
	for n := uint16(1); n < pcctl.MaxSeats; n++ {
		r.comes(n, "screen,input").types(scB)
	}
	p := r.somebody(9, "screen,input")
	p.say(pcctl.TypeStart, pcctl.Start{Session: p.sess, MediaPort: 9}.Marshal())
	p.has("busy", func() bool { return strings.HasPrefix(p.refused, "busy") })
	a.types(scA)
}

// ---- turns ----

func TestSeatsOneMessageEachInTurn(t *testing.T) {
	r := newCrowd(t, func(c *streamer.Config) { c.KeyField = slowField{60 * time.Millisecond} })
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	for _, p := range [][2]*person{{a, b}, {b, a}} {
		fast, other := p[0], p[1]
		time.Sleep(1100 * time.Millisecond) // the cap of 60 keys a second
		from := len(r.did())
		var last uint64
		for i := 0; i < 12; i++ {
			fast.send(key(scA, true))
			last = fast.send(key(scA, false))
		}
		r.until("the first of them", func() bool { return len(r.l.did) > from })
		n := len(r.did())
		other.must(input.Applied, key(scB, true))
		at := -1
		for i, s := range r.did() {
			if i >= n && strings.HasPrefix(s, "key 30") {
				at = i - n
				break
			}
		}
		// one that is in its probe, one in between, and one more for the way of the message here
		if at < 0 || at > 3 {
			t.Fatalf("the other one's key went in after %d of them\n%s", at, r.l.text())
		}
		fast.has("all its answers", func() bool { _, ok := fast.acks[last]; return ok })
		other.must(input.Applied, key(scB, false))
	}
}

func TestSeatsAFullQueueIsItsOwn(t *testing.T) {
	r := newCrowd(t, func(c *streamer.Config) { c.KeyField = slowField{20 * time.Millisecond} })
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	for i := 0; i < 1200; i++ { // more than queueAll
		b.send(key(scB, i%2 == 0))
	}
	for i := 0; i < 10; i++ {
		a.must(input.Applied, key(scA, true))
		a.must(input.Applied, key(scA, false))
	}
	r.until("an overflow", func() bool {
		s := r.agent.LastStats()
		return s != nil && s.Input != nil && s.Input.Overflow > 0
	})
}

// ---- what one holds, on the whole way ----

func TestSeatsAHeldCtrlOfADeadLine(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	a.must(input.Applied, key(scCtrl, true))
	b.has("held", func() bool { return b.st.Held })
	from := time.Now()
	b.must(input.Busy, key(scB, true))
	if d := time.Since(from); d < input.KeyWait || d > input.KeyWait+input.PauseMost+700*time.Millisecond { // this machine may stand still
		t.Fatalf("busy after %v", d)
	}
	for b.answer(key(scB, true)) != input.Applied {
		if time.Since(from) > input.DeadHolder+time.Second {
			t.Fatal("the other one cannot type")
		}
	}
	did := strings.Join(r.did(), "\n")
	if !strings.HasSuffix(did, "key 1d false false\nkey 30 false true") {
		t.Fatalf("\n%s", did)
	}
	b.has("not held", func() bool { return !b.st.Held })
	a.has("held", func() bool { return a.st.Held }) // b's letter is down
}

// Letters wait behind somebody's Shift; their answers come in the order of their numbers.
func TestSeatsAnswersComeInOrder(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	b.must(input.Applied, key(scA, true))
	a.must(input.Applied, key(0x2A, true))
	b.send(key(scB, true))               // waits
	b.send(key(scA, false))              // passes it (rule 2)
	b.send(b.at(input.KindButton, true)) // busy at once
	b.send(key(scB, false))              // waits behind
	r.until("the key-up", func() bool { return strings.HasSuffix(strings.Join(r.l.did, "\n"), "key 1e false false") })
	time.Sleep(60 * time.Millisecond)
	r.l.mu.Lock()
	early := len(b.seqs)
	r.l.mu.Unlock()
	if early != 1 {
		t.Fatalf("answers %v before the letter's", b.now().seqs)
	}
	a.must(input.Applied, key(0x2A, false))
	b.has("every answer", func() bool { return len(b.seqs) == 5 })
	for i, s := range b.seqs {
		if s != uint64(i+1) {
			t.Fatalf("answers in the order %v", b.now().seqs)
		}
	}
	if res := result(b.now().acks[2]); res != input.Applied {
		t.Fatalf("the letter that waited: %s", res)
	}
	if res := result(b.now().acks[4]); res != input.Busy {
		t.Fatalf("the click meanwhile: %s", res)
	}
}

// The PC itself stands still for longer than a letter waits. The key-up of the other one's Shift is on its way
// meanwhile, or comes right after it: the letter goes in, it is not refused for the PC's own pause.
func TestSeatsAPauseOfThePCRefusesNoLetter(t *testing.T) {
	for _, after := range []time.Duration{0, 100 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) {
			field := &onceSlowField{d: 2 * input.KeyWait}
			r := newCrowd(t, func(c *streamer.Config) { c.KeyField = field })
			a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
			a.must(input.Applied, key(0x2A, true))
			letter := b.send(key(scB, true)) // waits
			time.Sleep(50 * time.Millisecond)
			field.next.Store(true) // after the look at the letter's own field
			a.send(key(scA, true)) // the pause
			a.send(key(scA, false))
			if after > 0 {
				time.Sleep(field.d + after)
			}
			a.send(key(0x2A, false))
			b.has("the letter's answer", func() bool { _, ok := b.acks[letter]; return ok })
			if field.next.Load() {
				t.Fatal("there was no pause")
			}
			if res := result(b.now().acks[letter]); res != input.Applied {
				t.Fatalf("the letter: %s\n%s", res, r.l.text())
			}
		})
	}
}

// onceSlowField stands still at the next question only.
type onceSlowField struct {
	d    time.Duration
	next atomic.Bool
}

func (f *onceSlowField) Field() keyfield.Field {
	if f.next.CompareAndSwap(true, false) {
		time.Sleep(f.d)
	}
	return keyfield.Clear
}

// ... but somebody who holds Shift and never stops sending does not make the other one wait for ever.
func TestSeatsSomebodyWhoNeverStopsIsNotWaitedFor(t *testing.T) {
	r := newCrowd(t, func(c *streamer.Config) { c.KeyField = slowField{50 * time.Millisecond} })
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	a.must(input.Applied, key(0x2A, true))
	var last uint64
	for i := 0; i < 25; i++ {
		a.send(key(scA, true))
		last = a.send(key(scA, false))
	}
	from := time.Now()
	b.must(input.Busy, key(scB, true))
	r.l.mu.Lock()
	_, over := a.acks[last]
	r.l.mu.Unlock()
	if over {
		t.Fatalf("the letter was answered after everything of the other one, after %v", time.Since(from))
	}
}

// ---- a guest's limits, at the PC itself ----

func TestSeatsAGuestsLimits(t *testing.T) {
	r := newCrowd(t, nil)
	r.comes(0, member).tag(pcctl.SeatFiles, []byte{0}) // files are free
	r.until("the first one's files closed", func() bool { return strings.Contains(strings.Join(r.l.note, "\n"), "files 0 false applied") })
	g := r.comes(1, "screen,input,guest")
	g.types(scB)
	for _, e := range []input.Event{{Kind: input.KindSAS}, {Kind: input.KindClipPut, Units: []uint16{'x'}}, {Kind: input.KindClipGet}, {Kind: input.KindOutput, Output: 2}} {
		g.must(input.NoRight, e)
	}
	g.tag(pcctl.SeatFiles, []byte{1})
	g.types(scB)
	r.inj.setDesk("Winlogon")
	g.has("the prompt", func() bool { return g.st.Desktop == "Winlogon" })
	time.Sleep(1200 * time.Millisecond)
	g.must(input.SecureDesktop, g.at(input.KindButton, true))
	g.must(input.SecureDesktop, key(scB, true))
	if g.st.Hold != "" || r.noted("files 1") {
		t.Fatalf("hold %q\n%s", g.st.Hold, r.l.text())
	}
	if did := strings.Join(r.did(), "\n"); strings.Contains(did, "ctrl+alt+del") || strings.Contains(did, "clipboard") {
		t.Fatalf("\n%s", did)
	}
	if r.src.view.Shown != 1 {
		t.Fatal("another screen")
	}
}

func TestSeatsAWatchingGuestNeedsNoKey(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen,input")
	g := r.somebody(1, "screen,guest")
	g.who = "Nikos P."
	g.askSeat()
	g.grant(nil)
	g.has("a hello and a state", func() bool { return g.hello != nil && g.st.W != 0 })
	g.say(pcctl.TypeGo, nil)
	if !r.noted("Guest: Nikos P.") {
		t.Fatalf("the notice\n%s", r.l.text())
	}
	n := len(r.did())
	g.send(key(scB, true))
	a.types(scA)
	if len(r.did()) != n+2 || len(g.seqs) != 0 {
		t.Fatal("a watcher typed")
	}
	// clipboard beside guest is not a grant
	h := r.somebody(2, "screen,input,clipboard,guest")
	h.askSeat()
	h.grant(nil)
	h.has("a refusal", func() bool { return h.refused != "" })
}

// ---- coming in at a bad moment, also with the first person gone ----

func eachWay(t *testing.T, f func(t *testing.T, r *crowdRig, a *person, gone func())) {
	for _, first := range []bool{true, false} {
		t.Run(fmt.Sprintf("the first one there=%v", first), func(t *testing.T) {
			r := newCrowd(t, nil)
			a := r.comes(0, member)
			if first {
				f(t, r, a, func() {})
				return
			}
			b := r.comes(1, member)
			f(t, r, b, func() {
				a.tag(pcctl.TypeStop, []byte("left"))
				a.has("its end", func() bool { return len(a.ended) == 1 })
			})
		})
	}
}

func TestSeatsJoinDuringAPrompt(t *testing.T) {
	eachWay(t, func(t *testing.T, r *crowdRig, a *person, gone func()) {
		gone()
		r.inj.setDesk("Winlogon")
		a.has("click", func() bool { return a.st.Hold == input.HoldClick })
		a.must(input.Applied, a.at(input.KindButton, true))
		a.must(input.Applied, a.at(input.KindButton, false))
		a.must(input.Applied, key(scA, true))
		a.must(input.Applied, key(scA, false))
		b := r.comes(5, "screen,input")
		b.has("its own hold", func() bool { return b.st.Desktop == "Winlogon" && b.st.Hold == input.HoldClick })
		b.must(input.SecureDesktop, key(scB, true))
		a.types(scA)
		b.must(input.SecureDesktop, key(scB, true)) // somebody else's click is not theirs
		time.Sleep(input.PointerOwn)
		b.must(input.Applied, b.at(input.KindButton, true))
		b.must(input.Applied, b.at(input.KindButton, false))
		b.types(scB)
	})
}

func TestSeatsJoinOnTheSecondScreen(t *testing.T) {
	eachWay(t, func(t *testing.T, r *crowdRig, a *person, gone func()) {
		a.must(input.Applied, input.Event{Kind: input.KindOutput, Output: 2})
		a.has("the second screen", func() bool { return a.st.Gen == 2 })
		r.src.smaller()
		a.has("its new size", func() bool { return a.st.W == 160 })
		gone()
		b := r.comes(5, "screen,input")
		b.has("a state", func() bool { return b.st.W != 0 })
		if b.now().hello.W != 160 || b.now().hello.H != 90 || b.now().hello.Gen != a.now().st.Gen || b.now().st.Gen != a.now().st.Gen || b.now().st.Out != a.now().st.Out || b.now().st.W != 160 {
			t.Fatalf("hello %+v state %+v beside %+v", b.now().hello, b.now().st, a.now().st)
		}
		b.must(input.Applied, b.at(input.KindButton, true))
		b.must(input.Applied, b.at(input.KindButton, false))
		var x, y int
		for _, s := range r.did() {
			fmt.Sscanf(s, "button 1 true true %d %d", &x, &y)
		}
		if x < 32768 { // the right half of the desktop: the second screen
			t.Fatalf("the click landed at %d", x)
		}
	})
}

func TestSeatsJoinWhileCtrlIsHeld(t *testing.T) {
	eachWay(t, func(t *testing.T, r *crowdRig, a *person, gone func()) {
		gone()
		a.must(input.Applied, key(scCtrl, true))
		n := len(r.did())
		b := r.comes(5, "screen,input")
		b.has("a state", func() bool { return b.st.W != 0 })
		if !b.now().st.Held {
			t.Fatal("held is not said")
		}
		if len(r.did()) != n {
			t.Fatalf("the key came up\n%s", r.l.text())
		}
		a.must(input.Applied, key(scCtrl, false))
		b.types(scB)
	})
}

// ---- seats are apart ----

func TestSeatsNothingOfAnotherSeatWorks(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	a.types(scA)
	b.types(scB)
	// the other one's key and session
	wrong := func(sess [16]byte, k []byte) {
		t.Helper()
		seal := input.NewSealer(sess, k)
		for i := uint64(0); i < b.sent; i++ {
			seal.Seal(key(scB, true))
		}
		_, msg := seal.Seal(key(scB, true))
		c, err := input.CheckIngest(input.IngestKey(k), sess, input.ChanIn, msg)
		if err != nil {
			t.Fatal(err)
		}
		n, had := len(r.did()), len(b.now().seqs)
		b.say(pcctl.TypeInput, c.Forward())
		b.has("an answer", func() bool { return len(b.seqs) > had })
		if res := result(b.now().acks[b.sent+1]); res != input.BadMAC || len(r.did()) != n {
			t.Fatalf("answered %s", res)
		}
	}
	wrong(a.sess, a.key)
	wrong(b.sess, a.key)
	wrong(a.sess, b.key)
	// the other one's nonce and box in a start
	for i, bad := range []func(*plsg.Fields){
		func(f *plsg.Fields) { f.Nonce = a.nonce },
		func(f *plsg.Fields) { f.Box = a.box },
		func(f *plsg.Fields) { f.Session = plsg.UUID(a.sess) },
	} {
		c := r.somebody(uint16(2+i), "screen,input")
		c.askSeat()
		c.grant(bad)
		c.has("a refusal", func() bool { return c.refused != "" })
	}
	a.types(scA)
}

func TestSeatsUnknownIsDropped(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	b.tag('?', []byte("x"))
	r.somebody(7, "screen").tag(pcctl.TypeInput, []byte("x"))
	a.tag(pcctl.TypeInput, []byte("x")) // the first one's is never wrapped
	_ = r.srv.Write(pcctl.TypeSeat, []byte{1})
	b.tag(pcctl.SeatFiles, nil)
	b.types(scB)
	a.types(scA)
	if n := r.agent.C.SeatDropped.Load(); n != 5 {
		t.Fatalf("%d dropped", n)
	}
	if !r.agent.Connected() {
		t.Fatal("the connection went")
	}
}

// ---- life ----

func TestSeatsTheFirstOneLeaves(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, member), r.comes(1, member)
	a.must(input.Applied, key(scCtrl, true))
	a.tag(pcctl.TypeStop, []byte("left"))
	a.has("its end", func() bool { return len(a.ended) == 1 })
	b.types(scB)
	d := r.agent.C.SeatDropped.Load()
	n := len(r.did())
	a.send(key(scA, true)) // untagged, for nobody
	a.say(pcctl.TypeRelease, nil)
	a.say(pcctl.TypeRenew, nil)
	b.renew(nil)
	b.types(scB)
	b.must(input.Applied, input.Event{Kind: input.KindClipGet})
	if got := r.agent.C.SeatDropped.Load() - d; got != 3 || len(r.did()) != n+2 {
		t.Fatalf("%d dropped\n%s", got, r.l.text())
	}
	r.running("the first one left")
	// the last one leaves: the picture ends, and the next begins untagged
	b.tag(pcctl.TypeStop, []byte("left"))
	b.has("its end", func() bool { return len(b.ended) == 1 })
	for i := 0; r.agent.InSession(); i++ {
		if time.Sleep(time.Millisecond); i > 5000 {
			t.Fatal("the picture does not end")
		}
	}
	if len(a.now().ended) != 1 {
		t.Fatalf("something untagged was said: %q", a.now().ended)
	}
	r.comes(0, "screen,input").types(scA)
}

func TestSeatsTheLastGrantRunsOut(t *testing.T) {
	r := newCrowd(t, nil)
	short := func(v int) func(*plsg.Fields) { return func(f *plsg.Fields) { f.Valid = v } }
	come := func(n uint16, v int) *person {
		p := r.somebody(n, "screen,input")
		p.askSeat()
		p.grant(short(v))
		p.has("a hello", func() bool { return p.hello != nil })
		p.say(pcctl.TypeGo, nil)
		return p
	}
	a, b := come(0, 2), come(1, 5)
	a.has("its end", func() bool { return len(a.ended) == 1 })
	b.types(scB)
	b.has("its end", func() bool { return len(b.ended) == 1 })
	a.has("the picture's end", func() bool { return len(a.ended) == 2 })
	if !strings.HasPrefix(a.now().ended[0], "true ") || !strings.HasPrefix(a.now().ended[1], "false ") {
		t.Fatalf("%q", a.now().ended)
	}
}

func TestSeatsAWatcherFirstThenAMember(t *testing.T) {
	r := newCrowd(t, nil)
	a := r.comes(0, "screen")
	time.Sleep(100 * time.Millisecond)
	if r.noted("injector") {
		t.Fatal("an injector for a watcher")
	}
	b := r.comes(1, "screen,input")
	b.types(scB)
	b.must(input.Applied, b.at(input.KindButton, true))
	b.must(input.Applied, b.at(input.KindButton, false))
	r.l.mu.Lock()
	said := a.order
	r.l.mu.Unlock()
	if said != "NH" {
		t.Fatalf("the watcher heard %q", said)
	}
}

func TestSeatsUntaggedStopEndsEverybody(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, "screen,input"), r.comes(1, "screen,input")
	b.must(input.Applied, key(scCtrl, true))
	a.say(pcctl.TypeStop, []byte("over"))
	for i := 0; r.agent.InSession(); i++ {
		if time.Sleep(time.Millisecond); i > 5000 {
			t.Fatal("the picture does not end")
		}
	}
	if !strings.HasSuffix(strings.Join(r.did(), "\n"), "key 1d false false") {
		t.Fatal("Ctrl stays down")
	}
	if len(a.now().ended)+len(b.now().ended) != 0 {
		t.Fatalf("%q %q", a.now().ended, b.now().ended)
	}
}

// ---- files ----

func TestSeatsFilesAreOnesAtATime(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, member), r.comes(1, member)
	dials := func(n uint64) {
		t.Helper()
		r.until(fmt.Sprintf("%d files connections", n), func() bool { s := r.agent.LastStats(); return s != nil && s.Files != nil && s.Files.Dials == n })
	}
	dials(1)
	b.tag(pcctl.SeatFiles, []byte{1}) // the first one's is open
	b.types(scB)
	if r.noted("files 1") {
		t.Fatal("two at once")
	}
	a.tag(pcctl.SeatFiles, []byte{0})
	b.tag(pcctl.SeatFiles, []byte{1}) // at once: it waits until the other one's is really closed
	dials(2)
	if !r.noted("files 1 true applied") {
		t.Fatalf("\n%s", r.l.text())
	}
	b.tag(pcctl.TypeStop, []byte("left"))
	b.has("its end", func() bool { return len(b.ended) == 1 })
	a.tag(pcctl.SeatFiles, []byte{1})
	dials(3)
	a.types(scA)
}

// ---- the clipboard is the asker's ----

func TestSeatsSomebodyElsesCopy(t *testing.T) {
	r := newCrowd(t, nil)
	a, b := r.comes(0, member), r.comes(1, member)
	copies := func(p *person) uint64 {
		p.must(input.Applied, key(scCtrl, true))
		n := p.send(key(0x2E, true))
		p.must(input.Applied, key(0x2E, false))
		p.must(input.Applied, key(scCtrl, false))
		return n
	}
	units := func(p *person, k uint64) uint16 {
		t.Helper()
		p.must(input.Applied, input.Event{Kind: input.KindClipGet, CopyKey: k})
		r.l.mu.Lock()
		defer r.l.mu.Unlock()
		return p.acks[p.sent].N
	}
	if k := copies(a); units(a, k) != 2 {
		t.Fatal("their own copy is not given")
	}
	k := copies(a)
	copies(b)
	if units(a, k) != 0 {
		t.Fatal("somebody else's copy is given as theirs")
	}
}
