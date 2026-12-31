// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
	"github.com/proxylinkadmin/proxylink-stream/plss"
)

type plssRow struct {
	Name, Why, Text, Signature string
	After                      *string
}

type plssFixture struct {
	GrantPublic   string `json:"grant_public"`
	Support       int64
	PCPublic      string `json:"pc_public"`
	BoxPrivate    string `json:"box_private"`
	Accepted      []plssRow
	Refused       []plssRow
	RefusedShapes []plssRow `json:"refused_shapes"`
}

type supRig struct {
	t       *testing.T
	f       plssFixture
	s       *Server
	pl      *fakePlat
	box     [32]byte
	now     time.Time
	refused []string
}

func newSupRig(t *testing.T) *supRig {
	t.Helper()
	b, err := os.ReadFile("../plss/testdata/plss-grants.json")
	if err != nil {
		t.Fatal(err)
	}
	r := &supRig{t: t, pl: &fakePlat{policy: "services"}, now: time.Now()}
	if err := json.Unmarshal(b, &r.f); err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(r.hex(r.f.BoxPrivate))
	if err != nil {
		t.Fatal(err)
	}
	r.box = [32]byte(k.PublicKey().Bytes())
	r.s = &Server{P: r.pl, GrantPub: r.hex(r.f.GrantPublic), Device: "s157", Now: func() time.Time { return r.now },
		Support: &Support{ID: r.f.Support, KeySHA: plsg.KeySHA(r.hex(r.f.PCPublic)), Refused: func(w string) { r.refused = append(r.refused, w) }}}
	return r
}

func (r *supRig) hex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

// issued: the fixture's nonces are fixed, so this one is put on the service's list as if it had made it.
func (r *supRig) issued(row plssRow, k grant.Kind) (n [32]byte) {
	for _, l := range strings.Split(row.Text, "\n") {
		if v, ok := strings.CutPrefix(l, "nonce="); ok {
			copy(n[:], r.hex(v))
		}
	}
	if r.s.issued == nil {
		r.s.issued = map[[32]byte]issuedNonce{}
	}
	r.s.issued[n] = issuedNonce{at: r.now, kind: k}
	return n
}

func (r *supRig) give(row plssRow, k grant.Kind) input.Result {
	n := r.issued(row, k)
	wire := append([]byte(row.Text), r.hex(row.Signature)...)
	p := append(append([]byte{}, n[:]...), r.box[:]...)
	typ := byte(TRenew)
	if k == grant.Start {
		typ = TNotice
		p = append(append(p, 4), "s157"...)
	}
	res, _ := r.s.Handle(typ, append(p, wire...))
	return res
}

// Every row of the app's fixture, as the SERVICE meets it.
func TestSupportServiceTakesTheFixtureRowByRow(t *testing.T) {
	r := newSupRig(t)
	if res := r.give(r.f.Accepted[0], grant.Start); res != input.Applied || len(r.pl.notices) != 1 {
		t.Fatalf("start: %v %v", res, r.pl.notices)
	}
	if _, _, rights, live, ok := r.s.View(); !ok || !live || rights != plss.Granted {
		t.Fatalf("registered: %v %v %v", rights, live, ok)
	}
	if res := r.give(r.f.Accepted[1], grant.Renew); res != input.Applied {
		t.Fatalf("renew: %v", res)
	}
	f := newSupRig(t)
	f.s.Support.Files = true
	if a, b := f.give(f.f.Accepted[2], grant.Start), f.give(f.f.Accepted[3], grant.Renew); a != input.Applied || b != input.Applied || len(f.refused) != 0 {
		t.Fatalf("with files: %v %v %v", a, b, f.refused)
	}
	if len(r.refused) != 0 {
		t.Fatalf("good grants were refused: %v", r.refused)
	}
	rows := append(append([]plssRow{}, r.f.Refused...), r.f.RefusedShapes...)
	if len(rows) < 11 {
		t.Fatal("the fixture is empty")
	}
	for _, row := range rows {
		r := newSupRig(t)
		k := grant.Start
		if row.After != nil {
			if res := r.give(r.f.Accepted[0], grant.Start); res != input.Applied {
				t.Fatal(res)
			}
			k = grant.Renew
		}
		shown := len(r.pl.notices)
		if res := r.give(row, k); res != input.BadMAC || len(r.refused) != 1 || len(r.pl.notices) != shown {
			t.Errorf("%s: %v, refused %v, notices %d", row.Name, res, r.refused, len(r.pl.notices)-shown)
		}
	}
}

func TestSupportNonceIsUsedOnceAndExpiryIsNotARefusal(t *testing.T) {
	r := newSupRig(t)
	row := r.f.Accepted[0]
	if res := r.give(row, grant.Start); res != input.Applied {
		t.Fatal(res)
	}
	n := r.issued(row, grant.Start)
	delete(r.s.issued, n) // as after its first use
	p := append(append(append([]byte{}, n[:]...), r.box[:]...), 4)
	p = append(append(append(p, "s157"...), row.Text...), r.hex(row.Signature)...)
	if res, _ := r.s.Handle(TNotice, p); res != input.BadMAC || len(r.refused) != 1 {
		t.Fatalf("the same grant again: %v %v", res, r.refused)
	}
	// the renew's 41 seconds are over: it ran out, nobody forged anything
	r = newSupRig(t)
	r.give(row, grant.Start)
	n = r.issued(r.f.Accepted[1], grant.Renew)
	r.now = r.now.Add(42 * time.Second)
	wire := append([]byte(r.f.Accepted[1].Text), r.hex(r.f.Accepted[1].Signature)...)
	if res, _ := r.s.Handle(TRenew, append(append(append([]byte{}, n[:]...), r.box[:]...), wire...)); res != input.BadMAC || len(r.refused) != 0 {
		t.Fatalf("a renew that came too late: %v %v", res, r.refused)
	}
}

// Without the person's yes nothing starts a helper, and the managed service answers none of support's questions.
func TestSupportHasNoClipboardAndManagedHasNoIdentity(t *testing.T) {
	r := newSupRig(t)
	r.give(r.f.Accepted[0], grant.Start)
	for _, typ := range []byte{TClipPut, TClipGet} {
		if res, _ := r.s.Handle(typ, []byte{0, 65}); res != input.NoRight || r.pl.starts != 0 {
			t.Errorf("%c: %v, %d helpers", typ, res, r.pl.starts)
		}
	}
	m := &Server{P: &fakePlat{}, Device: "t7", Product: &Product{Tunnel: 7}}
	for _, typ := range []byte{TIdentity, TLink} {
		if res, out := m.Handle(typ, nil); res != input.NotInThisBuild || out != nil {
			t.Errorf("managed %c: %v %x", typ, res, out)
		}
	}
	// and a managed service refuses the support grant
	n := issue(t, m, grant.Start)
	row := r.f.Accepted[0]
	m.GrantPub = r.hex(r.f.GrantPublic)
	p := append(append(append([]byte{}, n[:]...), r.box[:]...), 2, 't', '7')
	if res, _ := m.Handle(TNotice, append(append(p, row.Text...), r.hex(row.Signature)...)); res != input.BadMAC {
		t.Errorf("a support grant at a managed service: %v", res)
	}
}

// The key goes to the worker through the pipe, once, and the link word comes back.
func TestSupportIdentityOnceThroughThePipe(t *testing.T) {
	want := SupportIdentity{ID: 157, Session: 3, Pin: PinPerson, Person: 2, Ingest: netip.MustParseAddrPort("127.0.0.1:47901")}
	for i := range want.Seed {
		want.Seed[i], want.RelayPub[i], want.GrantPub[i] = byte(i), byte(i+50), byte(i+100)
		want.SignIn[i] = byte(i + 150)
	}
	var words []byte
	s := &Server{P: &fakePlat{}, Support: &Support{ID: 157, Identity: want, Link: func(w byte) { words = append(words, w) }}}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	go s.Serve(r1, w2)
	c := NewClient(r2, w1)
	got, err := c.SupportIdentity()
	if err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	if len(ed25519.NewKeyFromSeed(got.Seed[:])) != ed25519.PrivateKeySize {
		t.Fatal("no key")
	}
	if _, err := c.SupportIdentity(); err == nil {
		t.Fatal("the identity was given twice")
	}
	if err := c.Link(LinkUp | LinkReady); err != nil || len(words) != 1 || words[0] != LinkUp|LinkReady {
		t.Fatalf("link: %v %v", err, words)
	}
	if err := c.Link(0x80); err == nil {
		t.Fatal("a bit that means nothing was taken")
	}
	w1.Close()
}

func TestSupportNoticeText(t *testing.T) {
	clipWords := map[string]string{"en": ", and can copy and paste text between this PC and theirs",
		"el": ", και να αντιγράφει και να επικολλά κείμενο ανάμεσα σε αυτόν τον υπολογιστή και στον δικό του"}
	if got, want := SupportNoticeText("Maria P.", "Example IT", "en", plss.Granted), "Maria P. from Example IT can see and control this PC, also permission prompts and the sign-in screen. Locking the PC does not end this. Press End session."; got != want {
		t.Errorf("%q", got)
	}
	if got := SupportNoticeText("Maria", "", "en", plss.Granted); !strings.HasPrefix(got, "Maria can see") {
		t.Errorf("%q", got)
	}
	if got := SupportNoticeText("Μαρία", "Example IT", "el", plss.Granted); !strings.HasPrefix(got, "Μαρία από Example IT: μπορεί") || !strings.Contains(got, "Τέλος συνεδρίας") {
		t.Errorf("%q", got)
	}
	// with files: these exact words, from the grant
	for lang, want := range map[string]string{
		"en": "Maria from Example IT can see and control this PC, also permission prompts and the sign-in screen, and can copy, rename and delete files. Locking the PC does not end this. Press End session.",
		"el": "Maria από Example IT: μπορεί να βλέπει και να χειρίζεται αυτόν τον υπολογιστή, και τα μηνύματα που ζητούν άδεια και την οθόνη σύνδεσης, και να αντιγράφει, να μετονομάζει και να διαγράφει αρχεία. Το κλείδωμα του υπολογιστή δεν το σταματά. Πατήστε Τέλος συνεδρίας.",
	} {
		if got := SupportNoticeText("Maria", "Example IT", lang, plss.GrantedFiles); got != want {
			t.Errorf("%s: %q", lang, got)
		}
		both := strings.Replace(want, map[string]string{"en": ", and can copy, r", "el": ", και να αντιγράφει, να"}[lang], clipWords[lang]+map[string]string{"en": ", and can copy, r", "el": ", και να αντιγράφει, να"}[lang], 1)
		if got := SupportNoticeText("Maria", "Example IT", lang, plss.GrantedFilesClipboard); got != both {
			t.Errorf("%s with both: %q", lang, got)
		}
		if got := SupportNoticeText("Maria", "Example IT", lang, plss.GrantedClipboard); !strings.Contains(got, clipWords[lang]+". ") {
			t.Errorf("%s with the clipboard: %q", lang, got)
		}
		if got := SupportNoticeText("Maria", "Example IT", lang, plss.Granted); got == want || strings.Contains(got, clipWords[lang]) || strings.Contains(got, "files") || strings.Contains(got, "αρχεία") {
			t.Errorf("%s without files: %q", lang, got)
		}
	}
}

// What config.json and the grant say together: only a grant that names files where the
// person was not asked for them is refused.
func TestSupportFilesNeedBothTheConfigAndTheGrant(t *testing.T) {
	for _, c := range []struct {
		config, grant bool
		want          input.Result
		rights        grant.Rights
	}{
		{true, true, input.Applied, plss.GrantedFiles},
		{true, false, input.Applied, plss.Granted},
		{false, false, input.Applied, plss.Granted},
		{false, true, input.BadMAC, 0},
	} {
		r := newSupRig(t)
		r.s.Support.Files = c.config
		row := r.f.Accepted[0]
		if c.grant {
			row = r.f.Accepted[2]
		}
		res := r.give(row, grant.Start)
		_, _, rights, _, ok := r.s.View()
		if res != c.want || rights != c.rights || ok != (c.want == input.Applied) || (len(r.refused) == 1) != (c.want != input.Applied) || (len(r.pl.notices) == 1) != ok {
			t.Errorf("%+v: %v, rights %v, refused %v, notices %d", c, res, rights, r.refused, len(r.pl.notices))
		}
	}
}

// The clipboard: config.json and the grant together, for a put and for a get. A window whose grant does not
// name it has none, also when the person agreed to it.
func TestSupportClipboardNeedsBothTheConfigAndTheGrant(t *testing.T) {
	text := []uint16{'κ', 'a'}
	for _, c := range []struct {
		config bool
		row    int
		start  input.Result
		clip   input.Result
	}{
		{true, 4, input.Applied, input.Applied},
		{true, 0, input.Applied, input.NoRight},
		{false, 0, input.Applied, input.NoRight},
		{false, 4, input.BadMAC, input.NoRight},
		{true, 6, input.Applied, input.Applied}, // with files
		{true, 2, input.Applied, input.NoRight},
		{false, 2, input.Applied, input.NoRight},
		{false, 6, input.BadMAC, input.NoRight},
	} {
		r := newSupRig(t)
		r.s.Support.Files, r.s.Support.Clipboard, r.s.Support.Unlocked = true, c.config, unlocked
		var put []uint16
		r.pl.helper = func(in io.Reader, out io.Writer) {
			_ = ServeHelper(in, out, func(u []uint16) error { put = u; return nil }, func() ([]uint16, error) { return text, nil })
		}
		if res := r.give(r.f.Accepted[c.row], grant.Start); res != c.start || (len(r.refused) == 1) != (res != input.Applied) || (len(r.pl.notices) == 1) != (res == input.Applied) {
			t.Errorf("%+v: start %v, refused %v, %d notices", c, res, r.refused, len(r.pl.notices))
		}
		res, _ := r.s.Handle(TClipPut, unitsBytes(text))
		if res != c.clip || (string(utf16.Decode(put)) == "κa") != (c.clip == input.Applied) {
			t.Errorf("%+v: put %v %v", c, res, put)
		}
		res, got := r.s.Handle(TClipGet, nil)
		if res != c.clip || string(got) != map[bool]string{true: string(unitsBytes(text))}[c.clip == input.Applied] {
			t.Errorf("%+v: get %v %x", c, res, got)
		}
		if (r.pl.starts == 1) != (c.clip == input.Applied) {
			t.Errorf("%+v: %d helpers", c, r.pl.starts)
		}
		if c.clip != input.Applied {
			continue
		}
		r.now = r.now.Add(7 * time.Minute) // the grant's time is over
		if res, _ := r.s.Handle(TClipGet, nil); res != input.Expired {
			t.Errorf("%+v: after the grant ran out: %v", c, res)
		}
		r.s.Handle(TEnd, []byte{0})
		if res, _ := r.s.Handle(TClipGet, nil); res != input.NoRight || r.s.help != nil {
			t.Errorf("%+v: after the window: %v, helper kept %v", c, res, r.s.help != nil)
		}
	}
}

// A renew of ours that names other rights than the start, more or fewer: the window ends as a revoke and
// the support session stands (nothing is "refused"). The next window's start grant is taken.
func TestSupportRenewWithOtherRightsEndsTheWindowOnly(t *testing.T) {
	for _, more := range []bool{true, false} {
		for _, config := range []bool{true, false} {
			r := newSupRig(t)
			r.s.Support.Files = config
			start, renew := r.f.Accepted[2], r.f.Accepted[1]
			if more {
				start, renew = r.f.Accepted[0], r.f.Accepted[3]
			} else if !config {
				continue
			}
			var ends []bool
			r.s.OnSessionEnd = func(revoke bool) { ends = append(ends, revoke) }
			if res := r.give(start, grant.Start); res != input.Applied {
				t.Fatal(res)
			}
			if res := r.give(renew, grant.Renew); res != input.RightsChanged || len(ends) != 1 || !ends[0] || len(r.refused) != 0 {
				t.Errorf("more %v: %v, ends %v, refused %v", more, res, ends, r.refused)
			}
			if _, _, _, _, ok := r.s.View(); ok || r.s.Counts.RightsChanged != 1 {
				t.Errorf("more %v: the window goes on", more)
			}
			if res := r.give(start, grant.Start); res != input.Applied || len(r.refused) != 0 {
				t.Errorf("more %v: the next window: %v", more, res)
			}
		}
	}
}

// The same of the clipboard: with other rights at a renew the window ends, and its helper with it.
func TestSupportRenewWithOtherClipboardEndsTheWindowOnly(t *testing.T) {
	for _, rows := range [][2]int{{4, 1}, {4, 7}, {0, 5}, {2, 7}} {
		r := newSupRig(t)
		r.s.Support.Files, r.s.Support.Clipboard, r.s.Support.Unlocked = true, true, unlocked
		ended := make(chan struct{})
		r.pl.helper = func(in io.Reader, out io.Writer) {
			_ = ServeHelper(in, out, nil, func() ([]uint16, error) { return nil, nil })
			close(ended)
		}
		if res := r.give(r.f.Accepted[rows[0]], grant.Start); res != input.Applied {
			t.Fatal(res)
		}
		had, _ := r.s.Handle(TClipGet, nil)
		if res := r.give(r.f.Accepted[rows[1]], grant.Renew); res != input.RightsChanged || len(r.refused) != 0 {
			t.Errorf("%v: %v %v", rows, res, r.refused)
		}
		if had == input.Applied {
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Errorf("%v: the helper lives on", rows)
			}
		}
		if res, _ := r.s.Handle(TClipGet, nil); res != input.NoRight {
			t.Errorf("%v: after it: %v", rows, res)
		}
	}
}
