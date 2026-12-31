// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

type fakePlat struct {
	mu      sync.Mutex
	notices []string
	marks   []string
	nudges  int
	ended   int
	policy  string
	sent    int
	helper  func(r io.Reader, w io.Writer) // the helper's behaviour
	starts  int
	noUser  bool
}

func (f *fakePlat) ShowNotice(en, t, mark string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notices = append(f.notices, t)
	f.marks = append(f.marks, mark)
	return "shown", nil
}
func (f *fakePlat) NudgeNotice()      { f.mu.Lock(); f.nudges++; f.mu.Unlock() }
func (f *fakePlat) EndNotice()        { f.mu.Lock(); f.ended++; f.mu.Unlock() }
func (f *fakePlat) SASPolicy() string { return f.policy }
func (f *fakePlat) CtrlAltDel() error { f.mu.Lock(); f.sent++; f.mu.Unlock(); return nil }
func (f *fakePlat) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if f.noUser {
		return nil, nil, nil, ErrNoUser
	}
	f.mu.Lock()
	f.starts++
	f.mu.Unlock()
	r1, w1 := io.Pipe() // service -> helper
	r2, w2 := io.Pipe() // helper -> service
	go func() { f.helper(r1, w2); w2.Close() }()
	return r2, w1, func() { r1.Close(); w2.Close() }, nil
}

type fx struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	srv  *Server
	plat *fakePlat
	now  time.Time
}

func newFx(t *testing.T) *fx {
	f := &fx{plat: &fakePlat{policy: "services"}, now: time.Now()}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	f.srv = &Server{P: f.plat, GrantPub: f.pub, Device: "pc-588", Skew: time.Minute, Now: func() time.Time { return f.now }}
	return f
}

func (f *fx) start(t *testing.T, r grant.Rights, name string) input.Result {
	n, _ := grant.NewNonce()
	_, box, _ := grant.NewBox()
	g := grant.Grant{Link: 926, Rights: r, Expiry: time.Now().Add(time.Minute).Unix(), Kind: grant.Start, Name: name}
	rand.Read(g.Session[:])
	w, _, err := grant.Issue(f.priv, n, "pc-588", box, g)
	if err != nil {
		t.Fatal(err)
	}
	p := append(append(append([]byte{}, n[:]...), box[:]...), byte(len("pc-588")))
	p = append(append(p, "pc-588"...), w[:]...)
	res, _ := f.srv.Handle(TNotice, p)
	return res
}

func TestTheNoticeComesFromAGrantTheServiceVerified(t *testing.T) {
	f := newFx(t)
	if r := f.start(t, grant.View|grant.Input|grant.ClipFromPC, "Νίκος Π."); r != input.Applied {
		t.Fatal(r)
	}
	want := "ProxyLink: συνδέθηκε τεχνικός: Νίκος Π. Μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο και να διαβάζει κείμενο από το πρόχειρο αυτού του υπολογιστή."
	if f.plat.notices[0] != want {
		t.Fatalf("notice:\n%s\nwant\n%s", f.plat.notices[0], want)
	}
	// a grant by another key: no notice, no session, no Ctrl+Alt+Del
	f2 := newFx(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	f2.priv = other
	if r := f2.start(t, grant.View|grant.Input, "X"); r != input.BadMAC {
		t.Fatalf("a grant the service cannot verify: %s", r)
	}
	if len(f2.plat.notices) != 0 {
		t.Fatal("a notice for an unverified grant")
	}
	if r, _ := f2.srv.Handle(TSAS, nil); r != input.NoRight {
		t.Fatalf("SAS with no verified session: %s", r)
	}
}

func TestNoticeTextsEnglish(t *testing.T) {
	cases := map[grant.Rights]string{
		grant.View:               "ProxyLink: technician Anna connected. They can see this screen.",
		grant.View | grant.Input: "ProxyLink: technician Anna connected. They can see this screen and use the mouse and keyboard.",
		grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC: "ProxyLink: technician Anna connected. They can see this screen, use the mouse and keyboard, put text on this PC's clipboard and read text from this PC's clipboard.",
	}
	for r, want := range cases {
		if got := NoticeText("Anna", r, "en"); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", r, got, want)
		}
	}
}

// Way (a): the policy is read, never written; a refusal is counted; one SAS
// per 5 s; only for a session whose verified grant names input.
func TestSASRules(t *testing.T) {
	f := newFx(t)
	f.start(t, grant.View, "A")
	if r, _ := f.srv.Handle(TSAS, nil); r != input.NoRight {
		t.Fatalf("SAS under a view grant: %s", r)
	}
	f.start(t, grant.View|grant.Input, "A")
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Applied || f.plat.sent != 1 {
		t.Fatalf("allowed policy: %s sent %d", r, f.plat.sent)
	}
	if r, _ := f.srv.Handle(TSAS, nil); r != input.RateCapped {
		t.Fatalf("a second within 5 s: %s", r)
	}
	f.now = f.now.Add(6 * time.Second)
	f.plat.policy = "unset"
	if r, _ := f.srv.Handle(TSAS, nil); r != input.SASPolicy || f.srv.Counts.SASRefusedPolicy != 1 || f.plat.sent != 1 {
		t.Fatalf("policy unset: %s, counted %d, sent %d", r, f.srv.Counts.SASRefusedPolicy, f.plat.sent)
	}
	if r, w := f.srv.Handle(TPolicy, nil); r != input.Applied || string(w) != "unset" {
		t.Fatalf("policy word %q", w)
	}
	f.srv.Handle(TEnd, []byte{0})
	f.now = f.now.Add(6 * time.Second)
	if r, _ := f.srv.Handle(TSAS, nil); r != input.NoRight {
		t.Fatalf("SAS after the session ended: %s", r)
	}
}

func goodHelper(r io.Reader, w io.Writer) {
	var clip []uint16
	_ = ServeHelper(r, w, func(u []uint16) error { clip = u; return nil }, func() ([]uint16, uint32, error) { return clip, 7, nil })
}

func TestClipboardThroughTheHelper(t *testing.T) {
	f := newFx(t)
	f.plat.helper = goodHelper
	if r, _ := f.srv.Handle(TClipGet, nil); r != input.NoRight {
		t.Fatal("a clipboard read with no session")
	}
	f.start(t, grant.View|grant.ClipToPC|grant.ClipFromPC, "A")
	if f.plat.starts != 0 {
		t.Fatal("the helper started with the session, not on first use")
	}
	if r, _ := f.srv.Handle(TClipPut, unitsBytes([]uint16{'h', 'i'})); r != input.Applied {
		t.Fatal(r)
	}
	r, p := f.srv.Handle(TClipGet, nil)
	if u, n, r := asClip(r, p); r != input.Applied || n != 7 || len(u) != 2 || string(rune(u[0])) != "h" {
		t.Fatalf("get: %s %v", r, p)
	}
	if f.plat.starts != 1 {
		t.Fatalf("helper started %d times", f.plat.starts)
	}
	f.srv.Handle(TEnd, []byte{0})
	if f.plat.ended != 1 {
		t.Fatal("the notice was not ended with the session")
	}
}

// An answer to nothing, a wrong id, more than the budget: the helper
// is ended; and it is started at most twice per session, never in a loop.
func TestAHelperThatSpeaksOutOfTurnIsEnded(t *testing.T) {
	cases := map[string]func(r io.Reader, w io.Writer){
		"wrong id": func(r io.Reader, w io.Writer) {
			for {
				if _, _, err := ReadFrame(r, MaxPayload); err != nil {
					return
				}
				WriteFrame(w, TAnswer, append(binary.BigEndian.AppendUint32(nil, 999), byte(input.Applied)))
			}
		},
		"over budget": func(r io.Reader, w io.Writer) {
			for {
				_, p, err := ReadFrame(r, MaxPayload)
				if err != nil {
					return
				}
				big := make([]byte, clipHead+2*input.MaxClipUnits+2)
				WriteFrame(w, TAnswer, append(append(append([]byte{}, p[:4]...), byte(input.Applied)), big...))
			}
		},
		"silent": func(r io.Reader, w io.Writer) { io.Copy(io.Discard, r) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			f.plat.helper = h
			f.start(t, grant.View|grant.ClipFromPC, "A")
			for i := 0; i < 4; i++ {
				if r, p := f.srv.Handle(TClipGet, nil); r != input.ClipFailed || len(p) != 0 {
					t.Fatalf("try %d: %s %d bytes", i, r, len(p))
				}
			}
			if f.plat.starts != 2 {
				t.Fatalf("helper started %d times in one session (at most 2)", f.plat.starts)
			}
		})
	}
}

func TestNobodySignedIn(t *testing.T) {
	f := newFx(t)
	f.plat.noUser = true
	f.start(t, grant.View|grant.ClipFromPC, "A")
	if r, _ := f.srv.Handle(TClipGet, nil); r != input.NoUser {
		t.Fatal(r)
	}
}

// The worker's client against a real server over pipes.
func TestClientAndServer(t *testing.T) {
	f := newFx(t)
	f.plat.helper = goodHelper
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	go f.srv.Serve(r1, w2)
	c := NewClient(r2, w1)
	n, _ := grant.NewNonce()
	_, box, _ := grant.NewBox()
	g := grant.Grant{Link: 926, Rights: grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC, Expiry: time.Now().Add(time.Minute).Unix(), Kind: grant.Start, Name: "Anna"}
	rand.Read(g.Session[:])
	wire, _, _ := grant.Issue(f.priv, n, "pc-588", box, g)
	if w := c.SessionStart(n, box, "pc-588", wire[:]); w != "shown" {
		t.Fatal(w)
	}
	if !strings.HasPrefix(f.plat.notices[0], "ProxyLink: συνδέθηκε") {
		t.Fatal(f.plat.notices)
	}
	if r := c.ClipPut([]uint16{'o', 'k'}); r != input.Applied {
		t.Fatal(r)
	}
	if u, _, r := c.ClipGet(); r != input.Applied || len(u) != 2 {
		t.Fatal(r, u)
	}
	if c.SASPolicy() != "services" || c.SAS() != input.Applied {
		t.Fatal("SAS")
	}
	c.SessionEnd(false)
	w1.Close()
}
