// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/screens"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

func supportConfig(console func() uint32) Config {
	return Config{Server: netip.MustParseAddrPort("10.100.0.1:47901"), Device: "s157", Priv: ed25519.NewKeyFromSeed(make([]byte, 32)),
		RelayPub: make([]byte, 32), GrantPub: make([]byte, 32),
		Support: &Support{ID: 157, Session: 1, Console: console, Redial: func() time.Duration { return time.Millisecond }, Link: func(byte) error { return nil }}}
}

// Every row of the app's fixture, as the WORKER meets it (its one door for grants).
func TestSupportWorkerTakesTheFixtureRowByRow(t *testing.T) {
	type row struct {
		Name, Why, Text, Signature string
		After                      *string
	}
	var f struct {
		GrantPublic   string `json:"grant_public"`
		Session       string
		PCPublic      string `json:"pc_public"`
		BoxPrivate    string `json:"box_private"`
		InputKey      string `json:"input_key"`
		Accepted      []row
		Refused       []row
		RefusedShapes []row `json:"refused_shapes"`
	}
	b, err := os.ReadFile("../plss/testdata/plss-grants.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	box, err := ecdh.X25519().NewPrivateKey(unhex(f.BoxPrivate))
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := plsg.ParseSessionID(f.Session)
	// only the public half of the fixture's key is known: the worker's key is public there too
	priv := append(make([]byte, 32), unhex(f.PCPublic)...)
	files := true
	verify := func(r row) (*Agent, checked, error) {
		a := &Agent{cfg: supportConfig(func() uint32 { return 1 })}
		a.cfg.Priv, a.cfg.GrantPub = priv, unhex(f.GrantPublic)
		if files {
			a.cfg.Files = noFiles{}
		}
		pd := &pending{start: pcctl.Start{Session: sid}, at: time.Now(), box: box, boxP: [32]byte(box.PublicKey().Bytes())}
		for _, l := range strings.Split(r.Text, "\n") {
			if v, ok := strings.CutPrefix(l, "nonce="); ok {
				copy(pd.nonce[:], unhex(v))
			}
		}
		want := grant.Start
		if r.After != nil {
			want = grant.Renew
		}
		g, err := a.verify(pd, append([]byte(r.Text), unhex(r.Signature)...), want, 0)
		return a, g, err
	}
	for _, r := range f.Accepted {
		a, g, err := verify(r)
		named := plss.Granted
		if strings.Contains(r.Text, "files") {
			named |= grant.Files
		}
		if strings.Contains(r.Text, "clipboard") {
			named |= plss.Clipboard
		}
		if err != nil || g.Rights != named || a.link.now() != 0 {
			t.Fatalf("%s: %v rights %v link %x", r.Name, err, g.Rights, a.link.now())
		}
		if r.After == nil {
			if k, err := g.open(box); err != nil || hex.EncodeToString(k) != f.InputKey {
				t.Fatalf("the input key: %v", err)
			}
		}
	}
	// a worker with no files pipe: a start that names files is refused as a forged one is; a renew that
	// does is not (renewed ends the window alone)
	files = false
	for _, r := range f.Accepted {
		a, _, err := verify(r)
		if bad := r.After == nil && strings.Contains(r.Text, "\nrights=screen,input,files"); bad != (err != nil) || bad != (a.link.now() == svcpipe.LinkRefused) {
			t.Errorf("no files pipe, %s: %v, link %x", r.Name, err, a.link.now())
		}
	}
	files = true
	rows := append(f.Refused, f.RefusedShapes...)
	if len(rows) < 11 {
		t.Fatal("the fixture is empty")
	}
	for _, r := range rows {
		if a, _, err := verify(r); err == nil || a.link.now() != svcpipe.LinkRefused {
			t.Errorf("%s: err %v, link %x", r.Name, err, a.link.now())
		}
	}
}

// countInj counts every call that would reach Windows.
type countInj struct {
	recInj
	n atomic.Int32
}

func (r *countInj) add() error                                  { r.n.Add(1); return nil }
func (r *countInj) count() int                                  { return int(r.n.Load()) }
func (r *countInj) Approve(string) error                        { return r.add() }
func (r *countInj) Key(uint16, bool, bool) error                { return r.add() }
func (r *countInj) Text([]uint16) error                         { return r.add() }
func (r *countInj) Move(int32, int32) error                     { return r.add() }
func (r *countInj) Button(byte, bool, bool, int32, int32) error { return r.add() }
func (r *countInj) Wheel(int16, int16, int32, int32) error      { return r.add() }

type namedSource struct {
	n      int
	during func() // runs while a picture is being taken
	closed bool
	empty  bool
}

func (*namedSource) Name() string     { return "test" }
func (*namedSource) Size() (int, int) { return 64, 64 }
func (s *namedSource) Next(time.Duration) (*media.Frame, error) {
	s.n++
	if s.during != nil {
		s.during()
	}
	if s.empty {
		return nil, nil // nothing new: the last picture would be sent again
	}
	return &media.Frame{W: 64, H: 64}, nil
}
func (s *namedSource) Close() error         { s.closed = true; return nil }
func (*namedSource) CaptureDesktop() string { return "Winlogon" }

type screensSource struct {
	namedSource
	wants []uint8
}

func (*screensSource) Screen() screens.View      { return screens.View{Shown: 2} }
func (s *screensSource) Want(id uint8, _ uint32) { s.wants = append(s.wants, id) }

// bareScreens: screens, and no desktop's name.
type bareScreens struct{ FrameSource }

func (bareScreens) Screen() screens.View { return screens.View{Shown: 2} }
func (bareScreens) Want(uint8, uint32)   {}

type noFiles struct{}

func (noFiles) Ask(byte, []byte) (r xfer.Result, b []byte) { return }

// The console is asked for before every input and around every picture. Nothing told the worker that it
// moved: the answer is simply another one at the next call.
func TestSupportInputAndPictureStopTheMomentTheConsoleMoves(t *testing.T) {
	var console atomic.Uint32
	console.Store(1)
	rec := &countInj{}
	src := &namedSource{}
	c := supportConfig(console.Load)
	c.NewInjector = func() (input.Injector, error) { return rec, nil }
	c.NewSource = func() (FrameSource, error) { return src, nil }
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	inj, _ := a.cfg.NewInjector()
	every := map[string]func() error{
		"approve": func() error { return inj.Approve("Default") },
		"key":     func() error { return inj.Key(30, false, true) },
		"key up":  func() error { return inj.Key(30, false, false) },
		"text":    func() error { return inj.Text([]uint16{65}) },
		"move":    func() error { return inj.Move(1, 1) },
		"button":  func() error { return inj.Button(0, true, true, 1, 1) },
		"wheel":   func() error { return inj.Wheel(1, 0, 1, 1) },
	}
	for name, f := range every {
		console.Store(1)
		if err := f(); err != nil {
			t.Fatalf("%s in the pinned session: %v", name, err)
		}
		n := rec.count()
		console.Store(2) // one call later
		if err := f(); !errors.Is(err, ErrConsoleMoved) || rec.count() != n {
			t.Errorf("%s after the console moved: %v, %d calls reached Windows", name, err, rec.count()-n)
		}
	}
	if d := inj.Desktop(); d != "" {
		t.Errorf("the desktop of another session: %q", d)
	}
	console.Store(1)
	s, err := a.cfg.NewSource()
	if err != nil {
		t.Fatal(err)
	}
	if f, err := s.Next(0); f == nil || err != nil {
		t.Fatal("no picture in the pinned session")
	}
	if d, ok := s.(desktopNamer); !ok || d.CaptureDesktop() != "Winlogon" {
		t.Error("the real source's desktop is not passed on")
	}
	console.Store(2)
	if f, err := s.Next(0); f != nil || !errors.Is(err, ErrConsoleMoved) || src.n != 1 {
		t.Errorf("a picture after the console moved: %v %v", f, err)
	}
	if _, err := a.cfg.NewSource(); !errors.Is(err, ErrConsoleMoved) {
		t.Errorf("a capture opened in another session: %v", err)
	}
	console.Store(0xFFFFFFFF)
	if inj.Key(30, false, true) == nil {
		t.Error("input while no session has the console")
	}
}

// The console moves WHILE a picture is taken: it may already be the other session's, so it goes nowhere.
func TestSupportPictureTakenWhileTheConsoleMovesIsThrownAway(t *testing.T) {
	for _, empty := range []bool{false, true} {
		var console atomic.Uint32
		console.Store(1)
		src := &namedSource{empty: empty}
		c := supportConfig(console.Load)
		c.NewSource = func() (FrameSource, error) { return src, nil }
		a, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		s, err := a.cfg.NewSource()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Next(0); err != nil {
			t.Fatal(err)
		}
		src.during = func() { console.Store(2) }
		if f, err := s.Next(0); f != nil || !errors.Is(err, ErrConsoleMoved) || src.n != 2 {
			t.Errorf("nothing new %v: picture %v, %v after %d captures", empty, f != nil, err, src.n)
		}
	}
}

// The same through the session's own input loop.
func TestSupportInputLoopRefusesWithNoNotification(t *testing.T) {
	var console atomic.Uint32
	console.Store(1)
	r := newLoopRig(t)
	c := supportConfig(console.Load)
	c.NewInjector = r.x.a.cfg.NewInjector
	if err := c.setSupport(); err != nil {
		t.Fatal(err)
	}
	r.x.a.cfg = c
	go r.x.inputLoop(1920, 1080, r.done)
	r.x.inputCh <- inNow(r.keyDown(0))
	wait := func(what string, f func() bool) {
		t.Helper()
		for i := 0; !f(); i++ {
			if i > 200 {
				t.Fatalf("%s: %v", what, r.results())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("the first key", func() bool { return r.results()[input.Applied] == 1 })
	n := r.inj.Downs()
	console.Store(2)
	r.x.inputCh <- inNow(r.keyDown(1))
	wait("the second key's answer", func() bool { m := r.results(); return len(m) == 2 && m[input.Applied] == 1 })
	if got := r.inj.Downs(); got != n {
		t.Fatalf("%d calls reached Windows after the console moved", got-n)
	}
	r.x.cancel(nil)
	<-r.done
}

// The PC's screens pass through the pin with everything else the source can, and only that: another one is asked
// for only while the session is in front of its person.
func TestSupportScreensPassThePin(t *testing.T) {
	var console atomic.Uint32
	console.Store(1)
	src := &screensSource{}
	for name, c := range map[string]struct {
		src         FrameSource
		named, many bool
	}{"both": {src, true, true}, "screens": {bareScreens{&namedSource{}}, false, true}, "a name": {&namedSource{}, true, false}, "neither": {struct{ FrameSource }{&namedSource{}}, false, false}} {
		p := pinned(c.src, func() bool { return true })
		d, named := p.(desktopNamer)
		ss, many := p.(ScreenSource)
		if named != c.named || many != c.many || named && d.CaptureDesktop() != "Winlogon" || many && ss.Screen().Shown != 2 {
			t.Errorf("%s: named %v, screens %v", name, named, many)
		}
	}
	c := supportConfig(console.Load)
	c.NewSource = func() (FrameSource, error) { return src, nil }
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := a.cfg.NewSource()
	ss := s.(ScreenSource)
	ss.Want(2, 1)
	console.Store(2) // another person has the screen
	ss.Want(1, 2)
	if len(src.wants) != 1 || src.wants[0] != 2 {
		t.Errorf("the capture was asked for %v", src.wants)
	}
	if f, err := s.Next(0); f != nil || !errors.Is(err, ErrConsoleMoved) {
		t.Errorf("a picture after it: %v", err)
	}
}

// Whatever the caller set: never beside Product. Files only with the pipe of the
// service. The clipboard's proof stays: the input loop uses it only in a session whose grant names the clipboard.
func TestSupportTakesAwayWhatItNeverHas(t *testing.T) {
	c := supportConfig(func() uint32 { return 1 })
	c.ClipSeq = func() uint32 { return 7 }
	c.OnSession = func(bool) error { return errors.New("a store") }
	c.FilesDesktop = func() string { return "Default" }
	c.NoticeOptional = true
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if a.cfg.Files != nil || a.cfg.ClipSeq == nil || a.cfg.OnSession != nil || a.cfg.FilesDesktop != nil || a.cfg.NoticeOptional {
		t.Fatal("something of a managed PC is left")
	}
	c.Files = noFiles{}
	if a, err := New(c); err != nil || a.cfg.Files == nil || a.cfg.FilesDesktop == nil {
		t.Fatalf("with a files pipe: %v", err)
	}
	c.Product = &Product{Tunnel: 157}
	if _, err := New(c); err == nil {
		t.Fatal("managed and support in one worker")
	}
	c.Product, c.Device = nil, "t157"
	if _, err := New(c); err == nil {
		t.Fatal("a tunnel's device id")
	}
}

// The link word: said when it changed, said again when it was not heard, the newest only.
func TestLinkWordIsSaidUntilHeard(t *testing.T) {
	l := linkState{poke: make(chan struct{}, 1)}
	heard := make(chan byte, 8)
	var fails atomic.Int32
	fails.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.set(svcpipe.LinkUp, true)
	go l.run(ctx, func(w byte) error {
		if fails.Add(-1) >= 0 {
			return errors.New("busy")
		}
		heard <- w
		return nil
	})
	next := func() byte {
		select {
		case w := <-heard:
			return w
		case <-time.After(5 * time.Second):
			t.Fatal("not said")
			return 0
		}
	}
	if w := next(); w != svcpipe.LinkUp {
		t.Fatalf("%x", w)
	}
	l.set(svcpipe.LinkUp, false)
	if w := next(); w != 0 {
		t.Fatalf("%x", w)
	}
}

// asSupport makes a rig's worker that of a support session.
func asSupport(console func() uint32) func(*Config) {
	return func(c *Config) {
		s := supportConfig(console)
		c.Device, c.Support = s.Device, s.Support
		if err := c.setSupport(); err != nil {
			panic(err)
		}
	}
}

func inSession1() uint32 { return 1 }

// Ctrl+C in a support session: the text only with the proof, and nothing is read without it. Never once
// another Windows session has the console.
func TestSupportCopyNeedsTheProofAndTheConsole(t *testing.T) {
	var console atomic.Uint32
	console.Store(1)
	r := newProofRig(t, true, asSupport(console.Load))
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true)
	if a := r.get(t, k); !noText(a) || r.svc.count() != 0 {
		t.Fatalf("nothing was copied: %+v, read %d times", a, r.svc.count())
	}
	r.clipSeq.Add(1)
	if a := r.get(t, k); a.Flags != input.ClipChanged || len(a.Units) != 3 || r.svc.count() != 1 {
		t.Fatalf("copied: %+v, read %d times", a, r.svc.count())
	}
	console.Store(2)
	r.send(t, input.Event{Kind: input.KindClipGet})
	for i := 0; r.results()[input.Stopped] == 0; i++ {
		if i > 300 {
			t.Fatalf("a get after the console moved: %v", r.results())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r.svc.count() != 1 {
		t.Fatal("the clipboard was read after the console moved")
	}
}

// A window without the clipboard in its grant: the clipboard's number is not even asked for.
func TestSupportWithoutTheClipboardAsksNothingOfIt(t *testing.T) {
	r := newLoopRig(t)
	var asked atomic.Int32
	r.x.a.cfg.ClipSeq = func() uint32 { asked.Add(1); return 7 }
	asSupport(inSession1)(&r.x.a.cfg)
	go r.x.inputLoop(320, 180, r.done)
	ch, msg := r.seal.Seal(input.Event{Kind: input.KindKey, Flags: input.FlagDown, Scan: scanC})
	fwd, _, _, _ := r.gate.Check(ch, msg, time.Now())
	r.x.inputCh <- inNow(fwd)
	for i := 0; r.results()[input.Applied] == 0; i++ {
		if i > 300 {
			t.Fatal("no answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.x.cancel(nil)
	<-r.done
	if asked.Load() != 0 {
		t.Fatal("it was asked")
	}
}

// handInj: an injector that says where the pointer is.
type handInj struct {
	recInj
	x, y int32
	said []string
}

func (h *handInj) Pointer() (int32, int32, bool) { return h.x, h.y, true }
func (h *handInj) to(what string, x, y int32) error {
	h.x, h.y, h.said = x, y, append(h.said, what)
	return nil
}
func (h *handInj) Move(x, y int32) error                      { return h.to("move", x, y) }
func (h *handInj) Button(_ byte, _, _ bool, x, y int32) error { return h.to("button", x, y) }
func (h *handInj) Wheel(_, _ int16, x, y int32) error         { return h.to("wheel", x, y) }

// While the person has the mouse, a move and a turn of the wheel leave the pointer where it is, a press does
// not, and the worker's log says it once.
func TestThePersonsHandInASupportSession(t *testing.T) {
	inj, lines := &handInj{}, 0
	c := supportConfig(func() uint32 { return 1 })
	c.NewInjector = func() (input.Injector, error) { return inj, nil }
	c.Logf = func(f string, _ ...any) {
		if strings.Contains(f, "the person at the PC moves the mouse") {
			lines++
		}
	}
	if err := c.setSupport(); err != nil {
		t.Fatal(err)
	}
	p, err := c.NewInjector()
	if err != nil {
		t.Fatal(err)
	}
	h := p.(pinnedInjector).hand
	h.Close() // no look between the events: this test moves the pointer
	_, _ = p.Move(10, 10), p.Wheel(120, 0, 11, 11)
	inj.x += 50
	_, _, _ = p.Move(20, 20), p.Wheel(120, 0, 20, 20), p.Move(21, 21)
	if inj.x != 61 || h.Held() != 3 || lines != 1 {
		t.Errorf("the pointer is at %d, %d held, %d lines", inj.x, h.Held(), lines)
	}
	_ = p.Button(1, true, true, 30, 30)
	if got := strings.Join(inj.said, " "); got != "move wheel button" || inj.x != 30 {
		t.Errorf("%s, at %d", got, inj.x)
	}
}
