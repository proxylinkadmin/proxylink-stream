// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/plss"
)

// Support mode: the temporary service of ONE Remote Support session (package supportsvc). The key of
// that service exists in its memory only, so its worker gets who it is through this pipe, which only
// SYSTEM can open, and never from a file or an argument. The worker says back what only it sees: the
// state of the connection to our server and why it stopped by itself.
//
//	worker -> service   'I' id(4)              who am I (once per worker)
//	service -> worker   'a' id(4) | result(1) | SupportIdentity
//	worker -> service   'L' id(4) | link(1)    the LinkXxx bits as they are now
//	service -> worker   'a' id(4) | result(1)
//	service -> worker   'E' id(4)              you are about to be ended: let go of every key and button
//	worker -> service   'E' id(4)              done; nothing more will be typed or clicked
//	service -> worker   'L'                    the console has gone to another session (TLeave)
//	service -> worker   'O' word               the support session is over, and the tool is not there to say it: tell our server
//
// The service checks every grant itself (package plss), as it does for a managed PC, with its own
// nonces. It takes no PLSG text and no other grant. The clipboard exists only when the person
// agreed to it (Support.Clipboard) and the grant names it, and only while Windows says that the session is
// unlocked (supportClip); the helper is the managed PC's. Files need the same yes twice (Support.Files), on a
// pipe of their own (package xfer).

const (
	TIdentity = 'I'
	TLink     = 'L'
	TLetGo    = 'E'
	TOver     = 'O'
)

// The bits of a link word. LinkReady stays set once said: it is about the whole session.
const (
	LinkUp      byte = 1 << iota // the connection to our server is up
	LinkReady                    // this worker told our server at least once that it is ready
	LinkRanOut                   // the grant ran out while the connection was up and no stop came
	LinkRefused                  // a grant came that must be refused
	LinkOver                     // our server says that the support session is over
	linkBits    = LinkUp | LinkReady | LinkRanOut | LinkRefused | LinkOver
)

// Pin: what one support worker shows, and nothing else.
type Pin byte

const (
	PinConsole Pin = 1 + iota // the session, while it has the console: Windows did not name who is signed in there
	PinRemote                 // a Remote Desktop session, while this sign-in is in front of it
	PinPerson                 // the session, while it has the console and this sign-in is at it
	PinNobody                 // the session, while it has the console and shows Windows' sign-in screen
)

// Support: what the service of a support session knows of itself.
type Support struct {
	ID     int64
	KeySHA string // plsg.KeySHA of the service's own public key
	// Files: this session may have files. A start grant that names them where it may not is refused, as a
	// forged one is: our server would go past what the person agreed to.
	Files bool
	// Clipboard: the same for copy and paste of text.
	Clipboard bool
	// Unlocked: does Windows say that the session the service is pinned to is in front of its person and is unlocked,
	// now? Asked for every put and get. nil and "it did not say" are no.
	Unlocked func() bool
	// Identity is handed to this worker once.
	Identity SupportIdentity
	// Link: the worker's newest link word. Refused: the SERVICE refused a grant.
	Link    func(word byte)
	Refused func(why string)

	given    bool // under Server.mu
	clipOver bool // the same: EndClipboard was called
}

// SupportIdentity: what a support worker needs to be one.
type SupportIdentity struct {
	ID       int64
	Seed     [ed25519.SeedSize]byte
	RelayPub [ed25519.PublicKeySize]byte
	GrantPub [ed25519.PublicKeySize]byte
	Session  uint32 // the Windows session it is pinned to
	Pin      Pin
	// Person: the how manieth sign-in of this support session it is, 1 = the one who said yes. 0: PinNobody and PinConsole.
	Person uint8
	SignIn [32]byte // the sign-in (capture.SignIn) of PinRemote and PinPerson
	Ingest netip.AddrPort
}

const identityFixed = 8 + ed25519.SeedSize + 2*ed25519.PublicKeySize + 4 + 2 + 32

func (i SupportIdentity) marshal() []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(i.ID))
	b = append(append(append(b, i.Seed[:]...), i.RelayPub[:]...), i.GrantPub[:]...)
	b = append(append(binary.BigEndian.AppendUint32(b, i.Session), byte(i.Pin), i.Person), i.SignIn[:]...)
	return append(b, i.Ingest.String()...)
}

func parseIdentity(b []byte) (i SupportIdentity, err error) {
	if len(b) <= identityFixed {
		return i, errors.New("svcpipe: an identity cut short")
	}
	i.ID = int64(binary.BigEndian.Uint64(b))
	b = b[8:]
	for _, to := range [][]byte{i.Seed[:], i.RelayPub[:], i.GrantPub[:]} {
		b = b[copy(to, b):]
	}
	i.Session = binary.BigEndian.Uint32(b)
	i.Pin, i.Person = Pin(b[4]), b[5]
	b = b[6+copy(i.SignIn[:], b[6:]):]
	i.Ingest, err = netip.ParseAddrPort(string(b))
	if err == nil && i.ID <= 0 {
		err = errors.New("svcpipe: an identity with no support id")
	}
	if err == nil && (i.Pin < PinConsole || i.Pin > PinNobody || (i.SignIn != [32]byte{}) != (i.Pin == PinRemote || i.Pin == PinPerson)) {
		err = errors.New("svcpipe: an identity that does not say whose screen it is")
	}
	return i, err
}

// SupportIdentity: the worker asks who it is. The answer's bytes are cleared once read.
func (c *Client) SupportIdentity() (SupportIdentity, error) {
	r, p := c.ask(TIdentity, nil)
	defer clear(p)
	if r != input.Applied {
		return SupportIdentity{}, fmt.Errorf("svcpipe: the service gave no identity (%s)", r)
	}
	return parseIdentity(p)
}

// Link: tell the service the link word. An error only means it was not heard: say it again.
func (c *Client) Link(word byte) error {
	if r, _ := c.ask(TLink, []byte{word}); r != input.Applied {
		return fmt.Errorf("svcpipe: the link word was not taken (%s)", r)
	}
	return nil
}

// OnLetGo: f lets go of every key and mouse button this worker holds down and returns when that is done;
// after it nothing more is typed or clicked. It is called when the service is about to end the worker.
func (c *Client) OnLetGo(f func()) { c.letGo.Store(&f) }

// letGoNow never waits for a request of ask's: the frame is one write, and a write is whole.
func (c *Client) letGoNow(f func(), id []byte) {
	f()
	_ = WriteFrame(c.w, TLetGo, id)
}

// letGo: the one question the service asks a worker, and the lock on what it writes to it.
type letGo struct {
	out sync.Mutex // held while a frame is written
	mu  sync.Mutex
	w   io.Writer // nil: Serve has not begun
	id  uint32    // of the question that waits; 0 = none
	yes chan struct{}
}

func (g *letGo) begin(w io.Writer) { g.mu.Lock(); g.w = w; g.mu.Unlock() }

func (g *letGo) write(typ byte, p []byte) error {
	g.mu.Lock()
	w := g.w
	g.mu.Unlock()
	g.out.Lock()
	defer g.out.Unlock()
	return WriteFrame(w, typ, p)
}

// done: the worker's word. One that nobody waits for, or with another id, says nothing.
func (g *letGo) done(p []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.id != 0 && len(p) == 4 && binary.BigEndian.Uint32(p) == g.id {
		g.id = 0
		close(g.yes)
	}
}

// LetGo asks the worker to let go of every key and button it holds down and waits for its word, never
// longer than most: a worker that hangs is ended all the same. true: it said so, or it was never served
// and so never held anything. Windows does not let go of a key whose sender is gone, so this comes before
// a worker is ended by force.
func (s *Server) LetGo(most time.Duration) bool {
	g := &s.going
	g.mu.Lock()
	if g.w == nil || g.id != 0 {
		defer g.mu.Unlock()
		return g.w == nil
	}
	g.id, g.yes = newID(), make(chan struct{})
	yes, p := g.yes, binary.BigEndian.AppendUint32(nil, g.id)
	g.mu.Unlock()
	go func() { _ = g.write(TLetGo, p) }() // a worker that does not read would hold a write for ever
	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case <-yes:
		return true
	case <-t.C:
		return false
	}
}

// Leave tells the worker that the console has gone to another Windows session: it says the end of the
// technician's window to our server and exits. Never waits. false: it was never served, so nobody hears.
func (s *Server) Leave() bool {
	s.going.mu.Lock()
	served := s.going.w != nil
	s.going.mu.Unlock()
	if served {
		go func() { _ = s.going.write(TLeave, nil) }()
	}
	return served
}

// Over: the worker tells our server that the support session is over and why, for a tool that is not there any more.
// Never waits. false: it was never served, so nobody hears.
func (s *Server) Over(word string) bool {
	s.going.mu.Lock()
	served := s.going.w != nil
	s.going.mu.Unlock()
	if served {
		go func() { _ = s.going.write(TOver, []byte(word)) }()
	}
	return served
}

// OnOver: f tells our server that the support session is over.
func (c *Client) OnOver(f func(word string)) { c.over.Store(&f) }

// supportHandle: the requests only support mode answers, and the ones it never does.
func (s *Server) supportHandle(typ byte, p []byte) (res input.Result, out []byte, mine bool) {
	switch typ {
	case TIdentity:
		if s.Support == nil {
			return input.NotInThisBuild, nil, true
		}
		if len(p) != 0 {
			return input.BadBody, nil, true
		}
		s.mu.Lock()
		given := s.Support.given
		s.Support.given = true
		s.mu.Unlock()
		if given {
			return input.NoRight, nil, true
		}
		return input.Applied, s.Support.Identity.marshal(), true
	case TLink:
		if s.Support == nil {
			return input.NotInThisBuild, nil, true
		}
		if len(p) != 1 || p[0]&^linkBits != 0 {
			return input.BadBody, nil, true
		}
		if s.Support.Link != nil {
			s.Support.Link(p[0])
		}
		return input.Applied, nil, true
	case TClipPut, TClipGet:
		if s.Support != nil {
			res, out = s.supportClip(typ, p)
			return res, out, true
		}
	}
	return 0, nil, false
}

// supportClip: one put or get. The worker knows a secure screen by the name of its desktop, and the lock
// screen's first picture, before the password box, is on the ordinary one (capture/sessionlock.go). So the
// service asks Windows for the lock itself, and once more when a get has its answer: the PC may have been
// locked while the helper worked.
func (s *Server) supportClip(typ byte, p []byte) (input.Result, []byte) {
	if !s.Support.Clipboard {
		return input.NoRight, nil
	}
	right := grant.ClipFromPC
	if typ == TClipPut {
		right = grant.ClipToPC
		if u, ok := bytesUnits(p); !ok || len(u) == 0 {
			return input.BadBody, nil
		}
	}
	if r := s.allowed(right); r != input.Applied {
		return r, nil
	}
	if s.clipOver() {
		return input.Stopped, nil
	}
	if !s.unlocked() {
		return input.SecureDesktop, nil
	}
	if typ == TClipGet {
		return s.stillOpen(s.helperDo(TClipGet, nil, 2*input.MaxClipUnits))
	}
	res, _ := s.helperDo(TClipPut, p, 0)
	if s.clipOver() {
		res = input.Stopped
	}
	return res, nil
}

// stillOpen: the helper's answer to a get goes on as it came, unread, or not at all.
func (s *Server) stillOpen(res input.Result, body []byte) (input.Result, []byte) {
	if !s.unlocked() {
		return input.SecureDesktop, nil
	}
	if s.clipOver() { // looked at last: nothing goes out after EndClipboard
		return input.Stopped, nil
	}
	return res, body
}

func (s *Server) unlocked() bool { return s.Support.Unlocked != nil && s.Support.Unlocked() }

func (s *Server) clipOver() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Support.clipOver
}

// EndClipboard ends the clipboard of this worker for good and does not wait: no helper starts any more, no text
// goes to the worker, and a request that waits for the helper is answered as soon as that one is gone. The
// service calls it before LetGo: the worker's word comes through the pipe that request holds up.
func (s *Server) EndClipboard() {
	s.mu.Lock()
	s.Support.clipOver = true
	h := s.help
	s.help = nil
	s.mu.Unlock()
	if h != nil {
		go h.kill() // closing its pipes can wait for the process to end
	}
}

// supportRefused: the service refused a grant. One whose time is over is a grant that ran out, not one
// that had to be refused.
func (s *Server) supportRefused(what string, err error) {
	s.logf("service: %s refused: %v", what, err)
	if s.Support.Refused != nil && !errors.Is(err, plss.ErrExpired) {
		s.Support.Refused(err.Error())
	}
}

// ErrFilesNotAgreed: a start grant names files, and this support session has none.
var ErrFilesNotAgreed = errors.New("a grant with files, and the person was not asked for files")

// ErrClipboardNotAgreed: the same for the clipboard.
var ErrClipboardNotAgreed = errors.New("a grant with the clipboard, and the person was not asked for the clipboard")

var errNonce = errors.New("the nonce is not one this service issued for it, was used, or is too old")

// noticeSupport: the service checks the start grant ITSELF and shows the notice from what it says.
func (s *Server) noticeSupport(n [grant.NonceLen]byte, box [grant.BoxLen]byte, dev string, wire []byte) (input.Result, []byte) {
	if dev != s.Device {
		return input.BadBody, nil
	}
	refuse := func(err error) (input.Result, []byte) {
		s.mu.Lock()
		s.Counts.NoticeFailed++
		s.mu.Unlock()
		s.supportRefused("a start grant", err)
		return input.BadMAC, nil
	}
	now := s.now()
	at, ok := s.take(n, grant.Start, now)
	if !ok {
		return refuse(errNonce)
	}
	// The session's id is the worker's to know (the Start it answers) and the worker checked it. The
	// service learns it here, from signed bytes, and holds every renew to it.
	msg, _, ok := plss.Split(wire)
	if !ok {
		return refuse(plss.ErrShape)
	}
	pre, err := plss.Parse(msg)
	if err != nil {
		return refuse(err)
	}
	g, err := plss.Verify(s.GrantPub, wire, plss.Expect{Support: s.Support.ID, KeySHA: s.Support.KeySHA, Session: pre.Session,
		Nonce: n, Box: box, Kind: grant.Start, IssuedAt: at, Now: now})
	if err == nil && g.Rights.Has(grant.Files) && !s.Support.Files {
		err = ErrFilesNotAgreed
	}
	if err == nil && g.Rights&plss.Clipboard != 0 && !s.Support.Clipboard {
		err = ErrClipboardNotAgreed
	}
	if err != nil {
		return refuse(err)
	}
	s.endSession(false)
	word, err := s.P.ShowNotice(SupportNoticeText(g.Who, g.Team, "en", g.Rights), SupportNoticeText(g.Who, g.Team, "el", g.Rights), NoticeMark(g.Who))
	if err != nil {
		s.countNoticeFailed("notice: " + err.Error())
		return input.Applied, []byte("failed")
	}
	s.mu.Lock()
	s.rights, s.expiry, s.starts = g.Rights, g.Expiry, 0
	s.session, s.link, s.box = g.Session, 0, box
	s.mu.Unlock()
	return input.Applied, []byte(word)
}

// renewSupport: a renew of the session the service registered: same session and box, a nonce this
// service issued for a renew and not used yet. One that is ours and names other rights than the start,
// more or fewer, ends the technician's window here and now (grant.RenewKeeps), and not the support
// session: the next window comes with a start grant of its own.
func (s *Server) renewSupport(p []byte) (input.Result, []byte) {
	if len(p) <= grant.NonceLen+grant.BoxLen {
		return input.BadBody, nil
	}
	var n [grant.NonceLen]byte
	var box [grant.BoxLen]byte
	copy(n[:], p)
	copy(box[:], p[grant.NonceLen:])
	wire := p[grant.NonceLen+grant.BoxLen:]
	s.mu.Lock()
	sid, rbox, had := s.session, s.box, s.rights != 0
	s.mu.Unlock()
	if !had {
		return input.NoRight, nil // the session ended meanwhile
	}
	now := s.now()
	at, ok := s.take(n, grant.Renew, now)
	err := errNonce
	var g plss.Grant
	if ok {
		// the box is the one registered at the start, never the one the worker names now
		g, err = plss.Verify(s.GrantPub, wire, plss.Expect{Support: s.Support.ID, KeySHA: s.Support.KeySHA, Session: sid,
			Nonce: n, Box: rbox, Kind: grant.Renew, IssuedAt: at, Now: now})
	}
	if err == nil && box != rbox {
		err = plss.ErrNotThis
	}
	if err != nil {
		s.countRenew(false)
		s.supportRefused("a renew grant", err)
		return input.BadMAC, nil
	}
	s.mu.Lock()
	if s.session != sid || s.rights == 0 {
		s.mu.Unlock()
		return input.NoRight, nil
	}
	if err := grant.RenewKeeps(s.rights, g.Rights); err != nil {
		s.Counts.RightsChanged++
		s.mu.Unlock()
		s.logf("service: %v", err)
		s.endSession(true)
		return input.RightsChanged, nil
	}
	defer s.mu.Unlock()
	if g.Expiry.After(s.expiry) {
		s.expiry = g.Expiry
	}
	s.Counts.Renewed++
	return input.Applied, nil
}

// SupportNoticeText: what the person at a support PC reads, from the signed grant only.
func SupportNoticeText(who, team, lang string, r grant.Rights) string {
	files, clip := r.Has(grant.Files), r&plss.Clipboard != 0
	if lang == "el" {
		if team != "" {
			who += " από " + team
		}
		more := ""
		if clip {
			more = ", και να αντιγράφει και να επικολλά κείμενο ανάμεσα σε αυτόν τον υπολογιστή και στον δικό του"
		}
		if files {
			more += ", και να αντιγράφει, να μετονομάζει και να διαγράφει αρχεία"
		}
		return who + ": μπορεί να βλέπει και να χειρίζεται αυτόν τον υπολογιστή, και τα μηνύματα που ζητούν άδεια και την οθόνη σύνδεσης" + more + ". " +
			"Το κλείδωμα του υπολογιστή δεν το σταματά. Πατήστε Τέλος συνεδρίας."
	}
	if team != "" {
		who += " from " + team
	}
	more := ""
	if clip {
		more = ", and can copy and paste text between this PC and theirs"
	}
	if files {
		more += ", and can copy, rename and delete files"
	}
	return who + " can see and control this PC, also permission prompts and the sign-in screen" + more + ". Locking the PC does not end this. Press End session."
}
