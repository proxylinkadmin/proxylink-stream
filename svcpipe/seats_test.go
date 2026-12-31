// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/inputkey"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

// crowdPlat: a Windows that shows notices for several people. standing is what is on the screen.
type crowdPlat struct {
	fakePlat
	standing *Notice
	changes  []Notice
	fails    bool
}

func (c *crowdPlat) ShowNotice(en, el, mark string) (string, error) {
	w, err := c.fakePlat.ShowNotice(en, el, mark)
	if err == nil {
		c.standing = &Notice{EN: en, EL: el, MarkEN: mark, MarkEL: mark, Open: 4 * time.Second}
	}
	return w, err
}
func (c *crowdPlat) EndNotice() { c.fakePlat.EndNotice(); c.standing = nil }
func (c *crowdPlat) ChangeNotice(n Notice) (string, error) {
	if c.fails {
		return "", errors.New("no")
	}
	c.changes = append(c.changes, n)
	c.standing = &n
	return "shown", nil
}

type crowdRig struct {
	*productRig
	pl *crowdPlat
	t  *testing.T
}

type soul struct {
	r      *crowdRig
	n      uint16
	sid    string
	box    [32]byte
	who    string
	rights []string
}

func newCrowd(t *testing.T) *crowdRig {
	r := &crowdRig{productRig: newProductRig(t), pl: &crowdPlat{}, t: t}
	r.s.P = r.pl
	return r
}

func (r *crowdRig) soul(n uint16, who, rights string) *soul {
	box, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p := &soul{r: r, n: n, who: who, rights: strings.Split(rights, ",")}
	copy(p.box[:], box.PublicKey().Bytes())
	p.sid = fmt.Sprintf("0b6c2f6e-3f7a-4c1e-9d2a-%012x", int(n)+1)
	return p
}

func (p *soul) do(typ byte, b []byte) (input.Result, []byte) {
	if p.n == 0 {
		return p.r.s.Handle(typ, b)
	}
	return p.r.s.Handle(TSeat, append([]byte{byte(p.n >> 8), byte(p.n), typ}, b...))
}

func (p *soul) nonce(k grant.Kind) (n [32]byte) {
	p.r.t.Helper()
	res, b := p.do(TNonce, []byte{byte(k)})
	if res != input.Applied {
		p.r.t.Fatalf("no nonce for %s: %s", p.who, res)
	}
	return [32]byte(b)
}

func (p *soul) wire(n [32]byte, kind string) []byte {
	f := plsg.Fields{Tunnel: 7, KeySHA: p.r.keySHA, Session: p.sid, Link: 926, Rights: p.rights, Valid: 360, Nonce: n, Who: p.who, Team: "Acme", Kind: kind, Box: p.box}
	if kind == "start" && strings.Contains(strings.Join(p.rights, ","), "input") {
		s16, _ := plsg.ParseSessionID(p.sid)
		sb, sl, _ := inputkey.Seal(p.box, s16, make([]byte, 32))
		f.SBox, f.Sealed = &sb, sl[:]
	}
	return plsg.Sign(p.r.gk, plsg.Message(f))
}

func (p *soul) start() string {
	n := p.nonce(grant.Start)
	res, w := p.do(TNotice, startBody(n, p.box, "t7", p.wire(n, "start")))
	if res != input.Applied {
		return res.String()
	}
	return string(w)
}

func (p *soul) renew() input.Result { return p.renewWith(p.nonce(grant.Renew)) }
func (p *soul) renewWith(n [32]byte) input.Result {
	res, _ := p.do(TRenew, renewBody(n, p.box, p.wire(n, "renew")))
	return res
}
func (p *soul) end(revoke bool) input.Result { res, _ := p.do(TEnd, []byte{b2b(revoke)}); return res }
func (p *soul) files(on bool) input.Result {
	res, _ := p.r.s.Handle(TSeat, []byte{byte(p.n >> 8), byte(p.n), TFiles, b2b(on)})
	return res
}

func (r *crowdRig) in(all ...*soul) {
	r.t.Helper()
	for _, p := range all {
		if w := p.start(); w != "shown" {
			r.t.Fatalf("%s: %s", p.who, w)
		}
	}
}

func (r *crowdRig) want(what string, got, want any) {
	r.t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		r.t.Fatalf("%s: got  %v\nwant %v", what, got, want)
	}
}

const all4 = "screen,input,files,clipboard"

// The words of the notice, whole.
func TestNoticeForSeveralPeople(t *testing.T) {
	m := grant.View | grant.Input | grant.Files | grant.ClipToPC | grant.ClipFromPC
	g, gi := grant.View|grant.Guest, grant.View|grant.Input|grant.Guest
	nikos, printer := Person{"Nikos P.", "Acme", m}, Person{"Printer support", "Acme", g}
	for _, c := range []struct {
		what           string
		all            []Person
		en, el, me, ml string
	}{
		{"one member", []Person{nikos},
			"ProxyLink: technician Nikos P. (Acme) connected. They can see this screen, use the mouse and keyboard, put text, pictures and files on this PC's clipboard, read text from this PC's clipboard and copy files to and from this PC as the signed-in user.",
			"ProxyLink: συνδέθηκε τεχνικός: Nikos P. (Acme). Μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο, να βάζει κείμενο, εικόνες και αρχεία στο πρόχειρο αυτού του υπολογιστή, να διαβάζει κείμενο από το πρόχειρο αυτού του υπολογιστή και να αντιγράφει αρχεία προς και από αυτόν τον υπολογιστή ως ο συνδεδεμένος χρήστης.",
			"ProxyLink · NP", "ProxyLink · NP"},
		{"one guest who watches", []Person{printer},
			"ProxyLink: 1 person is connected (Acme). Guest: Printer support can see this screen.",
			"ProxyLink: είναι συνδεδεμένο 1 άτομο (Acme). Επισκέπτης: Printer support. Μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · Guest", "ProxyLink · Επισκέπτης"},
		{"one guest who may control", []Person{{"Printer support", "Acme", gi}},
			"ProxyLink: 1 person is connected (Acme). Guest: Printer support can see this screen and use the mouse and keyboard.",
			"ProxyLink: είναι συνδεδεμένο 1 άτομο (Acme). Επισκέπτης: Printer support. Μπορεί να βλέπει αυτή την οθόνη και να χειρίζεται το ποντίκι και το πληκτρολόγιο.",
			"ProxyLink · Guest", "ProxyLink · Επισκέπτης"},
		{"one guest who may also copy", []Person{{"Printer support", "Acme", m | grant.Guest}},
			"ProxyLink: 1 person is connected (Acme). Guest: Printer support can see this screen, use the mouse and keyboard, and copy text and files to and from this PC.",
			"ProxyLink: είναι συνδεδεμένο 1 άτομο (Acme). Επισκέπτης: Printer support. Μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο και να αντιγράφει κείμενο και αρχεία προς και από αυτόν τον υπολογιστή.",
			"ProxyLink · Guest", "ProxyLink · Επισκέπτης"},
		{"a guest who may copy keeps a sentence of their own", []Person{nikos, {"Printer support", "Acme", m | grant.Guest}},
			"ProxyLink: 2 people are connected (Acme). Nikos P. can see this screen, use the mouse and keyboard, copy text and files to and from this PC, and put pictures on its clipboard. Guest: Printer support can see this screen, use the mouse and keyboard, and copy text and files to and from this PC.",
			"ProxyLink: είναι συνδεδεμένα 2 άτομα (Acme). Nikos P.: μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο, να αντιγράφει κείμενο και αρχεία προς και από αυτόν τον υπολογιστή και να βάζει εικόνες στο πρόχειρό του. Επισκέπτης: Printer support: μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο και να αντιγράφει κείμενο και αρχεία προς και από αυτόν τον υπολογιστή.",
			"ProxyLink · 2 people", "ProxyLink · 2 άτομα"},
		{"a share link without a name", []Person{{UnnamedGuest, "Acme", g}},
			"ProxyLink: 1 person is connected (Acme). A guest can see this screen.",
			"ProxyLink: είναι συνδεδεμένο 1 άτομο (Acme). Ένας επισκέπτης μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · Guest", "ProxyLink · Επισκέπτης"},
		{"a guest with a member's name", []Person{{"Nikos P.", "Acme", g}},
			"ProxyLink: 1 person is connected (Acme). Guest: Nikos P. can see this screen.",
			"ProxyLink: είναι συνδεδεμένο 1 άτομο (Acme). Επισκέπτης: Nikos P. Μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · Guest", "ProxyLink · Επισκέπτης"},
		{"two people, the guest came first", []Person{printer, nikos},
			"ProxyLink: 2 people are connected (Acme). Nikos P. can see this screen, use the mouse and keyboard, copy text and files to and from this PC, and put pictures on its clipboard. Guest: Printer support can see this screen.",
			"ProxyLink: είναι συνδεδεμένα 2 άτομα (Acme). Nikos P.: μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο, να αντιγράφει κείμενο και αρχεία προς και από αυτόν τον υπολογιστή και να βάζει εικόνες στο πρόχειρό του. Επισκέπτης: Printer support: μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · 2 people", "ProxyLink · 2 άτομα"},
		{"five people", []Person{nikos, {"Maria K.", "Acme", m}, {"Camera service", "Acme", gi}, {"ProxyLink staff", "Acme", m}, printer},
			"ProxyLink: 5 people are connected (Acme). Nikos P., Maria K. and ProxyLink staff can see this screen, use the mouse and keyboard, copy text and files to and from this PC, and put pictures on its clipboard. Guest: Camera service can see this screen and use the mouse and keyboard. Guest: Printer support can see this screen.",
			"ProxyLink: είναι συνδεδεμένα 5 άτομα (Acme). Nikos P., Maria K. και ProxyLink staff: μπορούν να βλέπουν αυτή την οθόνη, να χειρίζονται το ποντίκι και το πληκτρολόγιο, να αντιγράφουν κείμενο και αρχεία προς και από αυτόν τον υπολογιστή και να βάζουν εικόνες στο πρόχειρό του. Επισκέπτης: Camera service: μπορεί να βλέπει αυτή την οθόνη και να χειρίζεται το ποντίκι και το πληκτρολόγιο. Επισκέπτης: Printer support: μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · 5 people", "ProxyLink · 5 άτομα"},
		{"two companies, one who only watches, one with only the clipboard", []Person{{"Maria K.", "Acme", grant.View}, {"ProxyLink staff", "", grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC}, {UnnamedGuest, "Acme", g}},
			"ProxyLink: 3 people are connected. Maria K. (Acme) can see this screen. ProxyLink staff can see this screen, use the mouse and keyboard, and copy text to and from this PC. A guest (Acme) can see this screen.",
			"ProxyLink: είναι συνδεδεμένα 3 άτομα. Maria K. (Acme): μπορεί να βλέπει αυτή την οθόνη. ProxyLink staff: μπορεί να βλέπει αυτή την οθόνη, να χειρίζεται το ποντίκι και το πληκτρολόγιο και να αντιγράφει κείμενο προς και από αυτόν τον υπολογιστή. Ένας επισκέπτης (Acme) μπορεί να βλέπει αυτή την οθόνη.",
			"ProxyLink · 3 people", "ProxyLink · 3 άτομα"},
	} {
		n := NoticeOf(c.all)
		for _, x := range [][2]string{{n.EN, c.en}, {n.EL, c.el}, {n.MarkEN, c.me}, {n.MarkEL, c.ml}} {
			if x[0] != x[1] {
				t.Errorf("%s:\n got %s\nwant %s", c.what, x[0], x[1])
			}
		}
	}
}

func TestSeatsNoticeComesOpenAndGoesQuietly(t *testing.T) {
	r := newCrowd(t)
	a, b, c := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4), r.soul(2, "Printer support", "screen,guest")
	r.in(a)
	r.want("one member alone goes the old way", len(r.pl.changes), 0)
	r.clock = r.clock.Add(time.Minute) // folded
	r.in(b)
	r.want("somebody comes: open", r.pl.standing.Open, 6*time.Second)
	r.clock = r.clock.Add(time.Second)
	r.in(c)
	r.want("three", r.pl.standing.MarkEN, "ProxyLink · 3 people")
	r.want("a click opens it for", r.pl.standing.Again, 8*time.Second)
	r.clock = r.clock.Add(3 * time.Second)
	c.end(false)
	r.want("somebody leaves an open one: the rest of its time", r.pl.standing.Open, 5*time.Second)
	r.want("the words", r.pl.standing.EN, NoticeOf([]Person{{a.who, "Acme", r.s.rights}, {b.who, "Acme", r.s.rights}}).EN)
	r.clock = r.clock.Add(time.Minute)
	a.end(false) // the first one
	r.want("a folded one stays folded", r.pl.standing.Open, time.Duration(0))
	r.want("one member again: today's text", r.pl.standing.EN, NoticeText("Maria K. (Acme)", r.s.more[0].rights, "en"))
	r.want("and mark", r.pl.standing.MarkEN, "ProxyLink · MK")
	r.want("no gap", r.pl.ended, 0)
	b.end(false)
	r.want("the last one takes it down", r.pl.standing == nil, true)
}

func TestSeatsNoNoticeNoSeat(t *testing.T) {
	r := newCrowd(t)
	a, b := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4)
	r.in(a)
	was := *r.pl.standing
	r.pl.fails = true
	r.want("the one who joins", b.start(), "failed")
	r.want("what stands", *r.pl.standing, was)
	r.want("their clipboard", first(b.do(TClipGet, nil)), input.NoRight)
	r.want("the first one renews", a.renew(), input.Applied)
	r.pl.fails = false
	b.sid = strings.Replace(b.sid, "0b6c", "1b6c", 1)
	r.in(b)

	// somebody leaves and the notice cannot be drawn: it is tried again
	r.pl.fails = true
	b.end(false)
	r.want("the old one stands", r.pl.standing.MarkEN, "ProxyLink · 2 people")
	r.pl.fails = false
	r.want("a renewal", a.renew(), input.Applied)
	r.want("puts it right", r.pl.standing.MarkEN, "ProxyLink · NP")

	// a Windows that knows only one person's notice
	r.s.P = &fakePlat{}
	b.sid = strings.Replace(b.sid, "1b6c", "2b6c", 1)
	r.want("no way to show it", b.start(), "failed")
}

func first(r input.Result, _ []byte) input.Result { return r }

// What one does wrong, or asks for, costs them alone.
func TestSeatsOwnFaultOwnEnd(t *testing.T) {
	r := newCrowd(t)
	var ended []bool
	r.s.OnSessionEnd = func(revoke bool) { ended = append(ended, revoke) }
	a, b := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4)
	r.in(a, b)
	keep := a.nonce(grant.Renew)
	for i := 0; i < 50; i++ {
		b.nonce(grant.Renew)
	}
	r.want("A's renewal after B asked 50 times", a.renewWith(keep), input.Applied)
	n := a.nonce(grant.Renew)
	r.want("B with A's nonce", b.renewWith(n), input.BadMAC)
	r.want("A still has it", a.renewWith(n), input.Applied)

	sess, _, _, live, ok := r.s.View()
	a16, _ := plsg.ParseSessionID(a.sid)
	r.want("Files are the first person's", fmt.Sprint(sess == a16, live, ok), "true true true")
	b.rights = []string{"screen", "input"} // other rights
	r.want("B with other rights", b.renew(), input.RightsChanged)
	r.want("B is out", first(b.do(TClipGet, nil)), input.NoRight)
	r.want("A renews", a.renew(), input.Applied)
	r.want("A's Files went on", len(ended), 0)
	r.want("the notice", r.pl.standing.MarkEN, "ProxyLink · NP")

	c := r.soul(2, "Anna", all4) // a start beside others
	r.in(c)
	r.want("Files are still A's", len(ended), 0)
	r.want("the picture's notice was never taken down", r.pl.ended, 0)
	sess, _, _, _, _ = r.s.View()
	r.want("still A's", sess == a16, true)
}

func TestSeatsRefusedStarts(t *testing.T) {
	r := newCrowd(t)
	b := r.soul(1, "Maria K.", all4)
	r.want("no picture to join", b.start(), input.NoRight)
	r.in(r.soul(0, "Nikos P.", all4))
	r.in(b)
	r.want("the same seat again", b.start(), input.Replay)
	c := r.soul(2, "Anna", all4)
	c.sid = b.sid
	r.want("a session that runs", c.start(), input.Replay)
	for n := uint16(3); n <= 5; n++ {
		r.in(r.soul(n, "Anna", "screen"))
	}
	r.want("a sixth", r.soul(6, "Anna", "screen").start(), input.Busy)
	r.want("the picture", len(r.s.liveSeats()), 5)
	// another box than the grant's
	r.soul(1, "", "").end(false)
	d := r.soul(7, "Anna", "screen,input")
	n := d.nonce(grant.Start)
	wire := d.wire(n, "start")
	d.box[0] ^= 1
	res, _ := d.do(TNotice, startBody(n, d.box, "t7", wire))
	r.want("another box", res, input.BadMAC)
	// a new picture starts for everybody anew
	r.in(r.soul(0, "Nikos P.", all4))
	r.want("a new picture", len(r.s.liveSeats()), 1)
}

// At the service: a guest has what their grant names, and nothing else.
func TestSeatsAGuestAtTheService(t *testing.T) {
	r := newCrowd(t)
	a, g, w := r.soul(0, "Nikos P.", all4), r.soul(1, "Printer support", "screen,input,guest"), r.soul(2, "Eleni", "screen,guest")
	r.in(a, g, w)
	r.pl.policy = "services"
	a.files(false)
	for _, p := range []*soul{g, w} {
		r.want("Files", p.files(true), input.NoRight)
		r.want("the clipboard, read", first(p.do(TClipGet, nil)), input.NoRight)
		r.want("the clipboard, written", first(p.do(TClipPut, []byte{0, 97})), input.NoRight)
	}
	r.want("Ctrl+Alt+Del of one who watches", first(w.do(TSAS, nil)), input.NoRight)
	r.want("of one with control", first(g.do(TSAS, nil)), input.Applied)
	r.want("a member's right after it", first(a.do(TSAS, nil)), input.RateCapped)
}

// Lock the PC, at the service itself: a member whose grant has input, once in 5 s for all, done by the user's helper.
func TestSeatsWhoLocksThePC(t *testing.T) {
	r := newCrowd(t)
	locked, fails := 0, false
	r.pl.helper = func(rd io.Reader, w io.Writer) {
		_ = ServeUser(rd, w, nil, nil, func() error {
			if fails {
				return io.EOF
			}
			locked++
			return nil
		})
	}
	a, b, g, w := r.soul(0, "Nikos P.", "screen,input"), r.soul(1, "Maria K.", "screen,input"), r.soul(2, "Printer support", "screen,input,files,clipboard,guest"), r.soul(3, "Eleni", "screen")
	r.want("nobody is in", first(a.do(TLock, nil)), input.NoRight)
	r.in(a, b, g, w)
	r.want("a guest", first(g.do(TLock, nil)), input.NoRight)
	r.want("one who watches", first(w.do(TLock, nil)), input.NoRight)
	r.want("with a body", first(a.do(TLock, []byte{1})), input.BadBody)
	r.want("locked by them", locked, 0)
	r.want("a member", first(b.do(TLock, nil)), input.Applied)
	r.want("another right after", first(a.do(TLock, nil)), input.RateCapped)
	r.want("locked", locked, 1)
	r.clock = r.clock.Add(SASEvery)
	fails = true
	r.want("Windows refuses", first(a.do(TLock, nil)), input.InjectFailed)

	r = newCrowd(t)
	g = r.soul(0, "Printer support", "screen,input,guest")
	r.in(g)
	r.want("a guest who is alone", first(g.do(TLock, nil)), input.NoRight)
	r.want("started for them", r.pl.starts, 0)

	r = newCrowd(t)
	r.pl.helper = goodHelper // the support program's: it has no lock
	a = r.soul(0, "Nikos P.", "screen,input")
	r.in(a)
	r.want("a helper without it", first(a.do(TLock, nil)), input.InjectFailed)
	r.s.Support = &Support{}
	r.want("the support program", r.s.lock(&r.s.record, nil), input.NotInThisBuild)
}

// The one more list: both, beside a member and alone; one person at a time has Files.
func TestSeatsAGuestWithFilesAtTheService(t *testing.T) {
	r := newCrowd(t)
	r.pl.helper = goodHelper
	a, g := r.soul(0, "Nikos P.", all4), r.soul(1, "Printer support", "screen,input,files,clipboard,guest")
	r.in(a, g)
	r.want("while the member has them", g.files(true), input.Busy)
	a.files(false)
	r.want("Files", g.files(true), input.Applied)
	r.want("the clipboard, read", first(g.do(TClipGet, nil)), input.Applied)
	r.want("the clipboard, written", first(g.do(TClipPut, []byte{0, 97})), input.Applied)

	r = newCrowd(t)
	g = r.soul(0, "Printer support", "screen,input,files,clipboard,guest")
	r.in(g)
	_, _, rights, live, ok := r.s.View()
	r.want("who comes first has them from the start", fmt.Sprint(rights.FilesUsable(), live, ok), "true true true")
}

// A file that leaves for a guest opens the notice again, at most once in its time; for a member nothing changes.
func TestAFileForAGuestOpensTheNoticeAgain(t *testing.T) {
	for _, c := range []struct {
		rights string
		want   int
	}{{all4, 0}, {"screen,input,files,clipboard,guest", 1}} {
		r := newCrowd(t)
		r.in(r.soul(0, "Printer support", c.rights))
		n := r.pl.nudges
		r.s.FileLeaves()
		r.s.FileLeaves()
		r.want(c.rights, r.pl.nudges-n, c.want)
	}
}

func TestSeatsFilesBelongToOne(t *testing.T) {
	r := newCrowd(t)
	ends := 0
	r.s.OnSessionEnd = func(bool) { ends++ }
	a, b, c := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4), r.soul(2, "Anna", all4)
	r.in(a, b, c)
	r.want("B while A has them", b.files(true), input.Busy)
	r.want("A closes", a.files(false), input.Applied)
	_, _, _, _, ok := r.s.View()
	r.want("nobody's", fmt.Sprint(ok, ends), "false 1")
	r.want("B", b.files(true), input.Applied)
	sess, _, _, _, _ := r.s.View()
	b16, _ := plsg.ParseSessionID(b.sid)
	r.want("the gate answers for B", sess == b16, true)
	r.want("C", c.files(true), input.Busy)
	c.end(true)
	r.want("C's end is not the gate's", ends, 1)
	b.end(true)
	r.want("B's is", ends, 2)
	r.want("A again", a.files(true), input.Applied)
	a.end(false)
	r.want("the last end", ends, 3)
}

// One person's clipboard hangs: another one's renewal does not wait for it, and neither does Ctrl+Alt+Del.
func TestSeatsASlowClipboardDelaysNobodysRenewal(t *testing.T) {
	r := newCrowd(t)
	hang := make(chan struct{})
	defer close(hang)
	r.s.P = &hangPlat{crowdPlat: r.pl, hang: hang}
	r.s.HelperTimeout = 3 * time.Second
	a, b := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4)
	r.in(a, b)
	toSvc, fromWorker := io.Pipe()
	toWorker, fromSvc := io.Pipe()
	go func() { _ = r.s.Serve(toSvc, fromSvc) }()
	c := NewClient(toWorker, fromWorker)
	c.Apart = true
	got := make(chan input.Result, 1)
	go func() { _, _, res := c.Seat(1).ClipGet(); got <- res }()
	time.Sleep(100 * time.Millisecond)
	from := time.Now()
	n, err := c.Nonce(grant.Renew)
	if err != nil {
		t.Fatal(err)
	}
	r.want("A's renewal", c.Renew(n, a.box, a.wire(n, "renew")), input.Applied)
	if d := time.Since(from); d > time.Second {
		t.Fatalf("it took %s", d)
	}
	r.want("B's clipboard", <-got, input.ClipFailed)
	fromWorker.Close()
}

type hangPlat struct {
	*crowdPlat
	hang chan struct{}
}

func (h *hangPlat) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	r, _ := io.Pipe()
	_, w := io.Pipe()
	return r, w, func() {}, nil
}
