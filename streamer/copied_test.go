// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package streamer_test

import (
	"bytes"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// What is copied on the PC, asked over the files connection: the real worker, the real input loop, the server's side of the
// wire by hand, and in place of the service one that writes down what it is asked.

type copySvc struct {
	r        *crowdRig
	mu       sync.Mutex
	asks     [][]byte
	drops    int
	fetched  int    // downloads that were opened
	reads    int    // pieces of them
	during   func() // while the clipboard is read
	onRead   func(n int)
	onOpen   func()
	is       uint32 // the number the reader says; 0: the clipboard's
	copy     uint32 // the copy's number
	kind     byte
	contents []byte
}

func (s *copySvc) Ask(typ byte, p []byte) (xfer.Result, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch typ {
	case xfer.TCopied:
		if p[0]&4 != 0 {
			s.drops++
			return xfer.OK, nil
		}
		s.asks = append(s.asks, append([]byte(nil), p...))
		if s.during != nil {
			s.during()
		}
		s.copy++
		is := s.is
		if is == 0 {
			is = s.r.inj.clipSeq()
		}
		b := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, s.copy), is)
		return xfer.OK, append(append(b, s.kind, 0, 0, 0, 0), s.contents...)
	case xfer.TTransfer:
		if s.onOpen != nil {
			s.onOpen()
		}
		s.fetched++
	case xfer.TRead:
		s.reads++
		if s.onRead != nil {
			s.onRead(s.reads)
		}
		return xfer.OK, make([]byte, binary.BigEndian.Uint32(p[16:]))
	case xfer.TEndDown:
		return xfer.OK, make([]byte, 40)
	}
	return xfer.OK, nil
}

func (s *copySvc) set(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }
func (s *copySvc) asked() int   { s.mu.Lock(); defer s.mu.Unlock(); return len(s.asks) }

// copyRig: a person who has Files, their connection open.
type copyRig struct {
	*crowdRig
	svc  *copySvc
	conn *pcctl.Conn
	who  *person
	seq  uint64
	id   uint64
	auth *xfer.AuthorityStandIn
	desk atomic.Bool // the files worker sees the desktop itself, as on a PC; else only the input loop does
}

func newCopyRig(t *testing.T, rights string, others ...string) *copyRig {
	t.Helper()
	t.Parallel()
	c := &copyRig{svc: &copySvc{kind: xfer.CopyText, contents: make([]byte, 40)}}
	c.crowdRig = newCrowdNow(t, func(cfg *streamer.Config) {
		cfg.Files = c.svc
		cfg.FilesDesktop = func() string {
			if c.desk.Load() {
				return c.svc.r.inj.Desktop()
			}
			return "Default"
		}
	})
	c.svc.r = c.crowdRig
	if len(others) > 0 {
		c.comes(0, others[0])
		c.who = c.comes(1, rights)
		c.who.tag(pcctl.SeatFiles, []byte{1})
	} else {
		c.who = c.comes(0, rights)
	}
	select {
	case c.conn = <-c.files:
	case <-time.After(5 * time.Second):
		t.Fatal("no files connection")
	}
	c.conn.SetDeadAfter(time.Minute)
	if err := c.conn.Write(xfer.FHello, c.who.sess[:]); err != nil {
		t.Fatal(err)
	}
	c.conn.Write(xfer.FRate, binary.BigEndian.AppendUint32(nil, 400_000_000))
	c.auth = xfer.NewAuthority(c.gkey)
	c.auth.OpenSession(c.who.sess, xfer.SessRow{Device: streamer.ProductDeviceID(tunnel), Link: 926, User: "u", Team: "t",
		Rights: grant.View | grant.Input | grant.Files | grant.ClipFromPC})
	return c
}

func (c *copyRig) frame(want byte) []byte {
	c.t.Helper()
	for {
		typ, p, err := c.conn.Read()
		if err != nil {
			c.t.Fatalf("the files connection: %v", err)
		}
		if typ == want {
			return p
		}
	}
}

// ask: the question for a copy key, as their page seals it. The kind, 0 with a refusal's word.
func (c *copyRig) ask(key string) (xfer.Result, byte, uint32) {
	c.t.Helper()
	c.seq++
	time.Sleep(20 * time.Millisecond)
	folder := `known:copied\` + key
	b := append(binary.BigEndian.AppendUint64(nil, c.seq), 0, byte(len(folder)))
	b = append(append(b, folder...), xfer.ListTag(c.who.key, c.who.sess, c.seq, folder)...)
	c.conn.Write(xfer.FList, b)
	p := c.frame(xfer.FListing)
	r, said := xfer.Result(p[8]), p[10:]
	if r != xfer.OK {
		if len(said) != 0 {
			c.t.Fatalf("%s with %d bytes", r, len(said))
		}
		return r, 0, 0
	}
	if !bytes.Equal(said[:16], xfer.CopiedTag(c.who.key, c.who.sess, c.seq, folder, said[16:])) {
		c.t.Fatal("the seal is not good")
	}
	return r, said[16], binary.BigEndian.Uint32(said[17:])
}

// is: what the question is answered with, and that the clipboard was read (or not). A second question needs 2 s.
func (c *copyRig) is(what string, key uint64, want byte, read bool) uint32 {
	c.t.Helper()
	before := c.svc.asked()
	r, kind, n := c.ask(utoa(key))
	for end := time.Now().Add(6 * time.Second); r == xfer.ListCapped && time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
		r, kind, n = c.ask(utoa(key))
	}
	if r != xfer.OK || kind != want || (c.svc.asked() > before) != read {
		c.t.Fatalf("%s: %s, kind %d, read: %v; want kind %d, read: %v", what, r, kind, c.svc.asked() > before, want, read)
	}
	return n
}

// copied: their Ctrl+C, and the first thing a page does: it asks for a short text, and that makes the proof.
func (c *copyRig) copied() uint64 {
	c.t.Helper()
	k := c.who.copies()
	if c.who.units(k) == 0 {
		c.t.Fatal("their copy proves nothing")
	}
	return k
}

func (c *copyRig) refused(what string, key uint64, want xfer.Result) {
	c.t.Helper()
	before := c.svc.asked()
	if r, _, _ := c.ask(utoa(key)); r != want || c.svc.asked() != before {
		c.t.Fatalf("%s: %s, want %s, and no reading", what, r, want)
	}
}

func utoa(n uint64) string {
	b := []byte{}
	for ; n > 0 || len(b) == 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// fetch: the copy's bytes, as a signed download. How it ended, and how much came.
func (c *copyRig) fetch(n uint32, size uint64) (xfer.Result, uint64) {
	c.t.Helper()
	ticket, id, why := c.auth.Request(c.who.sess, "u", xfer.Down, `known:copied\`+utoa(uint64(n))+`\text`, xfer.ClipTextName, size, false)
	if why != "" {
		c.t.Fatal(why)
	}
	wire, _, err := c.auth.Authorize(ticket)
	if err != nil {
		c.t.Fatal(err)
	}
	c.conn.Write(xfer.FTransfer, wire)
	came := uint64(0)
	for {
		typ, p, err := c.conn.Read()
		if err != nil {
			c.t.Fatal(err)
		}
		switch typ {
		case xfer.FDown:
			came += uint64(len(p) - 16)
			c.conn.Write(xfer.FWindow, binary.BigEndian.AppendUint64(append([]byte(nil), p[:8]...), came))
		case xfer.FEnd:
			c.auth.Done(id, xfer.Result(p[8]), came, [32]byte{})
			return xfer.Result(p[8]), came
		}
	}
}

// lock: the lock came and is over again; now a hold waits for the click.
func (c *copyRig) lockedAndBack() {
	c.inj.setDesk("Winlogon")
	time.Sleep(1200 * time.Millisecond) // the loop looks once a second
	c.inj.setDesk("Default")
}

func (c *copyRig) clicks() {
	c.t.Helper()
	c.who.has("the hold asks for a click", func() bool { return c.who.st.Desktop == "Default" && c.who.st.Hold == input.HoldClick })
	c.who.must(input.Applied, c.who.at(input.KindButton, true))
	c.who.must(input.Applied, c.who.at(input.KindButton, false))
}

func TestACopysQuestionNeedsTheKeyThatCopied(t *testing.T) {
	c := newCopyRig(t, member)
	k := c.who.copies()
	c.is("the key", k, xfer.CopyText, true)
	c.is("another number", k+1, xfer.CopyNone, false)
	c.is("the button", 0, xfer.CopyText, true)
	k2 := c.copied()
	c.is("an older key", k, xfer.CopyNone, false)
	c.is("the newest", k2, xfer.CopyText, true)
	time.Sleep(4 * time.Second)
	c.is("remembered", k2, xfer.CopyText, true)
	time.Sleep(10 * time.Second)
	c.is("after ten seconds", k2, xfer.CopyNone, false)
}

func TestAKeyThatCopiedNothingProvesNothing(t *testing.T) {
	c := newCopyRig(t, member)
	c.who.must(input.Applied, key(scCtrl, true))
	k := c.who.send(key(0x2D, true)) // an X where nothing is selected
	c.who.must(input.Applied, key(0x2D, false))
	c.is("nothing copied", k, xfer.CopyNone, false)
	time.Sleep(3100 * time.Millisecond)
	c.lands() // somebody else, much later
	c.is("a change after three seconds", k, xfer.CopyNone, false)
}

// What the reader is told it may take: the proven number, and for how long another one is still this person's.
func TestAnotherNumberIsTakenOnlySoonAfterTheKey(t *testing.T) {
	c := newCopyRig(t, member)
	k := c.who.copies()
	c.is("the copy", k, xfer.CopyText, true)
	q := c.svc.asks[0]
	if n, ms := binary.BigEndian.Uint32(q[1:]), binary.BigEndian.Uint32(q[5:]); q[0] != 0 || n != c.inj.clipSeq() || ms == 0 || ms > 3000 {
		t.Fatalf("flags %d, number %d, newer for %d ms", q[0], n, ms)
	}
	proven := c.inj.clipSeq()
	time.Sleep(3 * time.Second)
	c.lands() // another program since
	c.svc.set(func() { c.svc.kind, c.svc.is = xfer.CopyNone, 0 })
	c.is("read as nothing", k, xfer.CopyNone, true)
	q = c.svc.asks[1]
	if n, ms := binary.BigEndian.Uint32(q[1:]), binary.BigEndian.Uint32(q[5:]); n != proven || ms != 0 {
		t.Fatalf("after 3 s: number %d, want %d, newer for %d ms, want 0", n, proven, ms)
	}
}

// The three looks, each with a lock that is over again: the hold waits for the click, and nothing is given before it. After
// it, what was proven or sealed before the lock is gone.
func TestALockBeforeTheQuestion(t *testing.T) {
	c := newCopyRig(t, member)
	k := c.who.copies()
	c.inj.setDesk("Winlogon")
	c.refused("while it is locked", k, xfer.Locked)
	c.inj.setDesk("Default")
	c.refused("the click is waited for", 0, xfer.WaitingForClick)
	c.clicks()
	c.is("the key from before the lock", k, xfer.CopyNone, false)
	c.is("the button", 0, xfer.CopyText, true)
}

func TestALockWhileTheClipboardIsRead(t *testing.T) {
	c := newCopyRig(t, member)
	k := c.who.copies()
	c.svc.set(func() { c.svc.during = c.lockedAndBack })
	if r, _, _ := c.ask(utoa(k)); r != xfer.WaitingForClick {
		t.Fatalf("the answer: %s", r)
	}
	if c.svc.set(func() { c.svc.during = nil }); c.svc.drops != 1 {
		t.Fatal("what was read is kept")
	}
	c.clicks()
	c.is("the key from before the lock", k, xfer.CopyNone, false)
	if r, _ := c.fetch(c.svc.copy, 100_000); r != xfer.NotFound || c.svc.fetched != 0 {
		t.Fatalf("what was read in the lock: %s", r)
	}
}

// The lock and its click both while a slow program delivers: nothing is on hold when the answer comes, and it is still not given.
func TestALockAndItsClickWhileTheClipboardIsRead(t *testing.T) {
	c := newCopyRig(t, member)
	c.svc.set(func() { c.svc.during = func() { c.lockedAndBack(); c.clicks() } })
	if r, kind, _ := c.ask("0"); r != xfer.OK || kind != xfer.CopyNone || c.svc.drops != 1 {
		t.Fatalf("the answer: %s, kind %d, dropped %d", r, kind, c.svc.drops)
	}
}

func TestALockBeforeTheFirstByte(t *testing.T) {
	c := newCopyRig(t, member)
	n := c.is("the copy", c.who.copies(), xfer.CopyText, true)
	c.lockedAndBack()
	time.Sleep(1200 * time.Millisecond)
	if r, came := c.fetch(n, 100_000); r != xfer.WaitingForClick || came != 0 || c.svc.fetched != 0 {
		t.Fatalf("before the click: %s, %d bytes", r, came)
	}
	c.clicks()
	if r, came := c.fetch(n, 100_000); r != xfer.NotFound || came != 0 || c.svc.fetched != 0 {
		t.Fatalf("after it: %s, %d bytes", r, came)
	}
	n = c.is("anew", 0, xfer.CopyText, true)
	if r, _ := c.fetch(n+1, 100_000); r != xfer.NotFound {
		t.Fatalf("a copy that was never given: %s", r)
	}
	if r, came := c.fetch(n, 100_000); r != xfer.OK || came != 100_000 {
		t.Fatalf("anew: %s, %d bytes", r, came)
	}
}

// A copy that travels is ended by the lock, not paused, also when the lock is over again before the next piece.
func TestALockWhileACopyTravels(t *testing.T) {
	for _, back := range []bool{false, true} {
		t.Run(map[bool]string{false: "locked", true: "waits for the click"}[back], func(t *testing.T) {
			c := newCopyRig(t, member)
			c.desk.Store(true)
			n := c.is("the copy", 0, xfer.CopyText, true)
			c.svc.set(func() {
				c.svc.onRead = func(i int) {
					if i == 3 {
						if c.lockedAndBack(); !back {
							c.inj.setDesk("Winlogon")
						}
					}
				}
			})
			r, came := c.fetch(n, 2_000_000)
			if want := map[bool]xfer.Result{false: xfer.Locked, true: xfer.WaitingForClick}[back]; r != want || came != 2*xfer.DataMsg {
				t.Fatalf("%s after %d bytes, want %s after two pieces", r, came, want)
			}
		})
	}
}

// ---- guests ----

func TestAGuestsCopyIsTheirOwnOrNothing(t *testing.T) {
	c := newCopyRig(t, guestFiles)
	c.svc.set(func() { c.svc.kind = xfer.CopyFiles })
	k := c.copied()
	c.is("their Ctrl+C", k, xfer.CopyFiles, true)
	if c.svc.asks[0][0] != 2 {
		t.Fatalf("flags %d: the reader is not told that it is a guest's", c.svc.asks[0][0])
	}
	c.is("the button", 0, xfer.CopyNone, false)
	k = c.copied()
	c.who.must(input.Applied, key(scA, true))
	c.lands()
	c.is("a key since", k, xfer.CopyNone, false)
	k = c.copied()
	c.is("anew", k, xfer.CopyFiles, true)
	c.who.must(input.Applied, c.who.at(input.KindButton, true))
	c.who.must(input.Applied, c.who.at(input.KindButton, false))
	c.is("a click since, though it was proven", k, xfer.CopyNone, false)
	c.svc.set(func() {
		c.svc.during = func() { c.who.must(input.Applied, key(scB, true)) }
	})
	k = c.copied()
	c.is("a key while it was read", k, xfer.CopyNone, true)
	if c.svc.drops == 0 {
		t.Fatal("what was read is kept")
	}
}

func TestAGuestNeverGetsAMembersCopy(t *testing.T) {
	c := newCopyRig(t, guestFiles, "screen,input,clipboard")
	m := c.all[0]
	still := func() { time.Sleep(nobodyElse) }
	mk := m.copies()
	c.is("a member's key", mk, xfer.CopyNone, false)
	c.is("the button", 0, xfer.CopyNone, false)
	still()
	c.is("their own, beside a member who does nothing", c.copied(), xfer.CopyText, true)
	k := c.copied()
	m.copies()
	c.is("a member copied since", k, xfer.CopyNone, false)
	still()
	k = c.copied()
	last := c.comes(2, "screen,input")
	c.is("somebody came", k, xfer.CopyNone, false)
	still()
	k = c.copied()
	last.tag(pcctl.TypeStop, []byte("left"))
	last.has("their end", func() bool { return len(last.ended) == 1 })
	c.is("somebody left", k, xfer.CopyNone, false)
	still()
	c.svc.set(func() { c.svc.during = func() { m.must(input.Applied, key(scA, true)) } })
	c.is("a member's key while it was read", c.copied(), xfer.CopyNone, true)
}

func TestACopyNeedsTheClipboardsRight(t *testing.T) {
	for rights, want := range map[string]xfer.Result{"screen,input,files": xfer.NoRight, member: xfer.OK} {
		t.Run(rights, func(t *testing.T) {
			c := newCopyRig(t, rights)
			if r, _, _ := c.ask("0"); r != want || (c.svc.asked() == 1) != (want == xfer.OK) {
				t.Fatalf("%s, want %s", r, want)
			}
		})
	}
}
