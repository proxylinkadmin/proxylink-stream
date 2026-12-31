// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package svcpipe is the worker's one channel to the SERVICE, and the
// service's one channel to the user's clipboard helper. Both are
// anonymous pipes the service makes and hands to the child at creation (the
// worker: through the handle list; the helper: as its stdin and stdout), so
// no local user can open either end by name (to be checked on a real PC).
//
// Frames, both ways and on both pipes: type(1) | length(4, big endian) |
// payload, at most MaxPayload. Every request carries a random 32-bit id that
// its answer must echo; an answer with another id is dropped (a
// late answer to one request must never be taken as the answer to the next).
//
// worker -> service (id(4) | ...)      service -> worker
//
//	'K' a nonce: kind(1) (product)      'a' answer: id(4) | result(1) | payload
//	'N' notice: nonce|box|dev|grant
//	'R' renew: nonce|box|grant
//	'n' the session ended
//	'S' Ctrl+Alt+Del
//	'Q' the SAS policy word
//	'P' clipboard put (UTF-16 BE)
//	'G' clipboard get
//	's' seat(2) | one of the above, for one of several people (seats.go)
//	                                     'L' leave (no id, no payload, never answered)
//
// service -> helper                  helper -> service
//
//	'P' id(4) | units                   'a' id(4) | result(1) | of a get: number(4) | units
//	'G' id(4)                           number: the clipboard's, read while it was open
//
// Every rule that decides lives in the SERVICE, never in the helper:
// the helper runs with the user's token, so a check it made would be a check
// the user can delete. The service takes from the helper ONLY the answer to
// the request it has outstanding, within that request's byte budget; anything
// else ends the helper. The helper is started on the first clipboard
// request of a session, never at session start, and at most once more after
// it ended (never in a loop).
package svcpipe

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/notice"
)

const (
	MaxPayload = 4 + 1 + clipHead + 2*input.MaxClipUnits + 512 // a grant message is ~420 bytes

	TNonce     = 'K' // product: the SERVICE mints the nonce a grant is signed over
	TNotice    = 'N'
	TRenew     = 'R'
	TEnd       = 'n'
	TSAS       = 'S'
	TLock      = 'k' // lock the PC: from the worker, and on to the user's helper
	TPolicy    = 'Q'
	TClipPut   = 'P'
	TClipGet   = 'G'
	TClipFiles = 'C' // what(1) paste(4) count(4): a paste the files gate has whole, on the clipboard (OnClipFiles)
	THealth    = 'H' // device signals: the restart policy's quick ends in a row and the healthy mark (health.go)
	TProved    = 'V' // a session sent frames and ended clean: the count of hung workers is forgotten (health.go)
	TAnswer    = 'a'
	TLeave     = 'L'             // service -> worker, unasked: the console has gone to another session; let go, say the end, exit (Server.Leave in support mode)
	AnswerWait = 8 * time.Second // the worker's wait for the service
	HelperWait = 5 * time.Second // the service's wait for the helper
	SASEvery   = 5 * time.Second
	// ClipFilesWait: the worker's wait for a TClipFiles. The files gate answers before (xfer.PasteWait).
	ClipFilesWait = 25 * time.Second
)

var ErrFrame = errors.New("svcpipe: bad frame")

func WriteFrame(w io.Writer, typ byte, p []byte) error {
	if len(p) > MaxPayload {
		return ErrFrame
	}
	b := make([]byte, 5, 5+len(p))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], uint32(len(p)))
	_, err := w.Write(append(b, p...))
	return err
}

func ReadFrame(r io.Reader, max int) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[1:]))
	if n > max || n > MaxPayload {
		return 0, nil, fmt.Errorf("%w: %d bytes announced", ErrFrame, n)
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[0], p, err
}

func unitsBytes(u []uint16) []byte {
	b := make([]byte, 0, 2*len(u))
	for _, x := range u {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

func bytesUnits(b []byte) ([]uint16, bool) {
	if len(b)%2 != 0 || len(b)/2 > input.MaxClipUnits {
		return nil, false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return u, true
}

// ---- the worker's side (implements streamer.PCService) ---------------------

// Client: one request at a time, an answer within Wait (AnswerWait when 0).
type Client struct {
	Wait    time.Duration
	Dropped uint64 // answers with an id nobody waits for (late ones)
	// Apart: a clipboard request is asked beside the others and not in one row with them, so that a
	// clipboard that hangs delays nobody's renewal. Only where the service answers it so (a managed
	// PC). Set before the first request.
	Apart bool

	out   sync.Mutex // held while a frame is written
	w     io.Writer
	main  lane
	clip  lane // Apart: the clipboard's
	dead  chan struct{}
	letGo atomic.Pointer[func()] // support mode only (OnLetGo)
	leave chan struct{}          // closed by the service's TLeave
}

// NewClient reads answers on its own goroutine (an anonymous pipe has no
// deadlines); a frame of a type it does not expect ends the client.
func NewClient(r io.Reader, w io.Writer) *Client {
	c := &Client{w: w, main: lane{ans: make(chan []byte, 4)}, clip: lane{ans: make(chan []byte, 4)}, dead: make(chan struct{}), leave: make(chan struct{})}
	go func() {
		defer close(c.dead)
		told := false
		for {
			typ, p, err := ReadFrame(r, MaxPayload)
			if f := c.letGo.Load(); err == nil && f != nil && typ == TLetGo && len(p) == 4 {
				go c.letGoNow(*f, p)
				continue
			}
			if err == nil && typ == TLeave && len(p) == 0 {
				if !told {
					told = true
					close(c.leave)
				}
				continue
			}
			if err != nil || typ != TAnswer || len(p) < 5 {
				return
			}
			to := &c.main
			if id := binary.BigEndian.Uint32(p); c.Apart && id == c.clip.id.Load() {
				to = &c.clip
			} else if c.Apart && id != c.main.id.Load() {
				continue // late
			}
			select {
			case to.ans <- p:
			default: // nobody reads: ask drops by id anyway
			}
		}
	}()
	return c
}

// Leave is closed once the service said that this worker's session has lost the console.
func (c *Client) Leave() <-chan struct{} { return c.leave }

// newID: a random, non-zero request id.
func newID() uint32 {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if id := binary.BigEndian.Uint32(b[:]); id != 0 {
			return id
		}
	}
}

// lane: requests that wait for each other, one at a time.
type lane struct {
	mu  sync.Mutex
	id  atomic.Uint32 // of the request that waits for its answer
	ans chan []byte
}

func (c *Client) ask(typ byte, p []byte) (input.Result, []byte) {
	l := &c.main
	if c.Apart && isClip(typ, p) {
		l = &c.clip
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	id := newID()
	l.id.Store(id)
	defer l.id.Store(0)
	c.out.Lock()
	err := WriteFrame(c.w, typ, append(binary.BigEndian.AppendUint32(nil, id), p...))
	c.out.Unlock()
	if err != nil {
		return input.Busy, nil
	}
	wait := c.Wait
	if wait <= 0 {
		wait = AnswerWait
		if clipKind(typ, p) == TClipFiles {
			wait = ClipFilesWait
		}
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case a := <-l.ans:
			if binary.BigEndian.Uint32(a) != id {
				atomic.AddUint64(&c.Dropped, 1) // a late answer to an earlier request: never this one's
				continue
			}
			return input.Result(a[4]), a[5:]
		case <-c.dead:
			return input.Busy, nil
		case <-t.C:
			return input.Busy, nil
		}
	}
}

// Nonce (product): the nonce the PC sends to ingest for a grant of this kind
// is minted by the SERVICE, which then takes a grant over it once, counting its validity from its
// own issue time. Any answer but a nonce is an error: the worker then refuses the start.
func (c *Client) Nonce(kind grant.Kind) ([grant.NonceLen]byte, error) {
	return asNonce(c.ask(TNonce, []byte{byte(kind)}))
}

func asNonce(r input.Result, p []byte) (n [grant.NonceLen]byte, err error) {
	if r != input.Applied || len(p) != grant.NonceLen {
		return n, fmt.Errorf("svcpipe: the service gave no nonce (%s)", r)
	}
	copy(n[:], p)
	return n, nil
}

func (c *Client) SessionStart(n [grant.NonceLen]byte, box [grant.BoxLen]byte, device string, wire []byte) string {
	return asWord(c.ask(TNotice, startBody(n, box, device, wire)))
}

func startBody(n [grant.NonceLen]byte, box [grant.BoxLen]byte, device string, wire []byte) []byte {
	p := append(append(append([]byte{}, n[:]...), box[:]...), byte(len(device)))
	return append(append(p, device...), wire...)
}

func parseStart(p []byte) (n [grant.NonceLen]byte, box [grant.BoxLen]byte, dev string, wire []byte, ok bool) {
	o := grant.NonceLen + grant.BoxLen
	if len(p) < o+1 || len(p) < o+1+int(p[o]) {
		return n, box, "", nil, false
	}
	copy(n[:], p)
	copy(box[:], p[grant.NonceLen:])
	o++
	dl := int(p[o-1])
	return n, box, string(p[o : o+dl]), p[o+dl:], true
}

func asWord(r input.Result, word []byte) string {
	if r != input.Applied {
		return "failed"
	}
	return string(word)
}

// SessionEnd: the worker's session ended. revoke: it ended by a revoke (a
// rights change, a renew the worker refused, a stop the server marked as a
// revoke), so the files gate deletes an upload's part it still holds.
// The worker sends its own files abort and waits for its answer BEFORE this.
func (c *Client) SessionEnd(revoke bool) { c.ask(TEnd, []byte{b2b(revoke)}) }

func b2b(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func (c *Client) Renew(n [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) input.Result {
	r, _ := c.ask(TRenew, renewBody(n, box, wire))
	return r
}

func renewBody(n [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) []byte {
	return append(append(append([]byte{}, n[:]...), box[:]...), wire...)
}

func (c *Client) SAS() input.Result { r, _ := c.ask(TSAS, nil); return r }

// Lock: lock the PC, by the signed-in user's own process.
func (c *Client) Lock() input.Result { r, _ := c.ask(TLock, nil); return r }

func (c *Client) SASPolicy() string {
	r, w := c.ask(TPolicy, nil)
	if r != input.Applied {
		return "unknown"
	}
	return string(w)
}

func (c *Client) ClipPut(u []uint16) input.Result { r, _ := c.ask(TClipPut, unitsBytes(u)); return r }

func (c *Client) ClipFiles(what byte, paste, count uint32) input.Result {
	r, _ := c.ask(TClipFiles, clipFilesBody(what, paste, count))
	return r
}

func clipFilesBody(what byte, paste, count uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{what}, paste), count)
}

func (c *Client) ClipGet() ([]uint16, uint32, input.Result) {
	return asClip(c.ask(TClipGet, nil))
}

// clipHead: what stands before the text in the helper's answer to a get: the clipboard's number (4), read while it was
// open. The service copies both; the worker reads them (asClip).
const clipHead = 4

func asClip(r input.Result, p []byte) ([]uint16, uint32, input.Result) {
	n := uint32(0)
	if len(p) >= clipHead {
		n, p = binary.BigEndian.Uint32(p), p[clipHead:]
	} else if r == input.Applied {
		return nil, 0, input.ClipFailed
	}
	u, r := asUnits(r, p)
	return u, n, r
}

func asUnits(r input.Result, p []byte) ([]uint16, input.Result) {
	if r != input.Applied {
		return nil, r
	}
	u, ok := bytesUnits(p)
	if !ok {
		return nil, input.ClipFailed
	}
	return u, input.Applied
}

// ---- the service's side ---------------------------------------------------

// Platform: what the service does on Windows (winsvc), faked in tests.
type Platform interface {
	// ShowNotice starts the notice process in the console user's session
	// with the user's token and the text in English and Greek (the notice
	// shows the one its user's Windows speaks) and its folded mark
	// (NoticeMark); "no_user" when nobody is signed in. A new notice begins
	// unfolded.
	ShowNotice(en, el, mark string) (word string, err error)
	EndNotice()
	// NudgeNotice: something arrived on the PC (text put on its clipboard,
	// later files): start the SAME notice again, so it opens for
	// notice.UnfoldFor. No channel to the notice: a new process is the only
	// way it hears anything. Never brings back a notice that was closed on
	// the PC (that is the person's, and the technician's window says so).
	NudgeNotice()
	SASPolicy() string
	CtrlAltDel() error
	// StartHelper starts the clipboard helper with the user's token; its
	// stdout and stdin. ErrNoUser when nobody is signed in.
	StartHelper() (io.ReadCloser, io.WriteCloser, func(), error)
}

var ErrNoUser = errors.New("svcpipe: nobody is signed in at the console")

// Server: the service's handling of ONE worker.
type Server struct {
	P        Platform
	GrantPub ed25519.PublicKey
	Device   string
	Skew     time.Duration
	// Product: non-nil on a PC the product's install job installed. Every
	// grant is then the product's PLSG text (package plsg), checked against THIS tunnel and THIS
	// device key's fingerprint; the older binary grant is refused.
	Product *Product
	// Support (support.go): non-nil in the temporary service of a Remote Support session. Every grant
	// is then a PLSS2 text (package plss) and nothing else is taken. Never beside Product.
	Support *Support
	Logf    func(string, ...any)
	Now     func() time.Time
	// Health (device signals, health.go): the restart policy's quick ends in a row as the service counts them NOW
	// and its healthy mark in seconds. nil = this service cannot say (the worker is then never
	// ready).
	// hungInARow: workers in a row that ended with ExitHung, none proved since.
	Health func() (quickEnds int, healthySeconds int, hungInARow int)
	// Proved: the worker said a session sent frames and ended clean. nil = not in this build.
	Proved func()
	// HelperTimeout: the wait for the helper's answer, and for an unasked
	// frame to be taken (0 = HelperWait). Shorter only in tests.
	HelperTimeout time.Duration
	// OnSessionEnd: told when the registered session ends, so the files
	// gate (xfer.Service) ends its helper too. revoke: the end is a revoke (a
	// rights change seen here, or the worker said so on TEnd): an upload's
	// part is deleted, whatever order the worker's files abort and this
	// end arrive in.
	OnSessionEnd func(revoke bool)
	// OnClipFiles (a managed PC): the files gate puts a paste of this session on the clipboard, as the signed-in
	// user. nil: this program has no paste of files.
	OnClipFiles func(session [grant.SessionLen]byte, what byte, paste, count uint32) input.Result
	// OnPersonEnd: this person's session is over. Not told when they only give Files to somebody else. It must
	// not wait.
	OnPersonEnd func(session [grant.SessionLen]byte)

	mu       sync.Mutex
	record             // the first person's
	more     []*record // a managed PC: everybody who joined, by seat number (seats.go)
	files    int       // the seat the files gate answers for; 0 = the first person's, nobody = none
	folds    time.Time // when the open notice folds, as far as the service knows
	stale    bool      // the notice still names somebody who left: it could not be drawn anew
	unseen   bool      // nobody was signed in to see it: the next renewal shows it, open
	lastSAS  time.Time
	lastLock time.Time
	nudged   time.Time // the last NudgeNotice
	help     *helper
	clip     sync.Mutex                           // one clipboard request at a time (Serve)
	issued   map[[grant.NonceLen]byte]issuedNonce // product: nonces this service minted, not yet used
	going    letGo                                // support mode only (support.go)

	Counts struct {
		SASSent, SASRefusedPolicy, SASRefusedRate, SASRefusedRight, SASRefusedExpired, HelperStarts, HelperKilled, NoticeFailed uint64
		Renewed, RenewRefused, RightsChanged, NoticeNudged                                                                      uint64
	}
}

// record: one person's session, from the grant the service checked itself.
type record struct {
	seat      uint16
	rights    grant.Rights // 0 = none
	expiry    time.Time    // the newest verified grant's; honoured until expiry + Skew
	session   [grant.SessionLen]byte
	link      uint64
	box       [grant.BoxLen]byte
	starts    int    // helper starts in this session
	who, team string // a managed PC: the notice's words
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) helperWait() time.Duration {
	if s.HelperTimeout > 0 {
		return s.HelperTimeout
	}
	return HelperWait
}

func (s *Server) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

// Serve answers the worker's requests until its pipe ends; then everything
// the session started (notice, helper) is ended.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	defer s.endSession(false) // the pipe closed: a drop; the server's cleaner takes what is left
	s.going.begin(w)
	for {
		typ, p, err := ReadFrame(r, MaxPayload)
		if err != nil {
			return err
		}
		if len(p) < 4 {
			return ErrFrame // no id to answer: the worker is not ours
		}
		if typ == TLetGo && s.Support != nil {
			s.going.done(p) // an answer itself: nothing is said back
			continue
		}
		if s.Product != nil && isClip(typ, p[4:]) {
			// beside the others: a clipboard that hangs delays nobody's renewal
			go func() {
				s.clip.Lock()
				defer s.clip.Unlock()
				_ = s.answer(typ, p)
			}()
			continue
		}
		if err := s.answer(typ, p); err != nil {
			return err
		}
	}
}

func (s *Server) answer(typ byte, p []byte) error {
	res, out := s.Handle(typ, p[4:])
	return s.going.write(TAnswer, append(append(append([]byte{}, p[:4]...), byte(res)), out...))
}

// Handle one request (exported for the tests).
func (s *Server) Handle(typ byte, p []byte) (input.Result, []byte) {
	if res, out, mine := s.supportHandle(typ, p); mine {
		return res, out
	}
	if typ == TSeat {
		return s.seatHandle(p)
	}
	return s.handle(&s.record, typ, p)
}

// handle: one request of one person.
func (s *Server) handle(who *record, typ byte, p []byte) (input.Result, []byte) {
	switch typ {
	case TNonce:
		return s.issueNonce(who.seat, p)
	case TNotice:
		return s.notice(p)
	case TRenew:
		return s.renew(who, p)
	case TEnd:
		// a reason byte: 1 = revoke, 0 = not; nothing else
		if len(p) != 1 || p[0] > 1 {
			return input.BadBody, nil
		}
		s.endOne(who, p[0] == 1)
		return input.Applied, nil
	case TPolicy:
		return input.Applied, []byte(s.P.SASPolicy())
	case THealth:
		return s.health(p)
	case TProved:
		return s.proved(p)
	case TSAS:
		return s.sas(who)
	case TLock:
		return s.lock(who, p), nil
	case TClipPut:
		u, ok := bytesUnits(p)
		if !ok || len(u) == 0 {
			return input.BadBody, nil
		}
		if r := s.allowed(who, grant.ClipToPC); r != input.Applied {
			return r, nil
		}
		res, _ := s.helperDo(who, TClipPut, unitsBytes(u), 0)
		if res == input.Applied {
			s.nudge()
		}
		return res, nil
	case TClipFiles:
		return s.clipFiles(who, p), nil
	case TClipGet:
		if r := s.allowed(who, grant.ClipFromPC); r != input.Applied {
			return r, nil
		}
		// Reading the signed-in user's clipboard is the more invasive direction: a get that
		// was answered opens the notice again, at most once per its unfold time, as a put does.
		return s.nudgedOn(s.helperDo(who, TClipGet, nil, clipHead+2*input.MaxClipUnits))
	}
	return input.BadBody, nil
}

// mayPaste: what a paste of files needs: the clipboard's right and those of files, whoever has Files now; never a
// guest's, whatever their grant says.
func mayPaste(r grant.Rights) bool {
	return r.Has(grant.ClipToPC) && r.FilesUsable() && !r.Has(grant.Guest)
}

func (s *Server) clipFiles(who *record, p []byte) input.Result {
	if len(p) != 9 {
		return input.BadBody
	}
	if s.OnClipFiles == nil || s.Support != nil {
		return input.NotInThisBuild
	}
	if r := s.allowed(who, grant.ClipToPC); r != input.Applied {
		return r
	}
	s.mu.Lock()
	may, session := mayPaste(who.rights), who.session
	s.mu.Unlock()
	if !may {
		return input.NoRight
	}
	res := s.OnClipFiles(session, p[0], binary.BigEndian.Uint32(p[1:]), binary.BigEndian.Uint32(p[5:]))
	if res == input.Applied {
		s.nudge()
	}
	return res
}

// notice: the SERVICE checks the grant's signature itself (the worker could
// say anything), registers the session's rights, and shows the notice from
// what the signed grant says. A failure is a failure.
func (s *Server) notice(p []byte) (input.Result, []byte) {
	n, box, dev, wire, ok := parseStart(p)
	if !ok {
		return input.BadBody, nil
	}
	if s.Support != nil {
		return s.noticeSupport(n, box, dev, wire)
	}
	if s.Product != nil {
		return s.noticeProduct(0, n, box, dev, wire)
	}
	if dev != s.Device || len(wire) != grant.WireLen {
		return input.BadBody, nil
	}
	var sid [grant.SessionLen]byte
	copy(sid[:], wire)
	link := binary.BigEndian.Uint64(wire[grant.SessionLen:])
	g, err := grant.Verify(s.GrantPub, n, dev, box, wire, grant.Start, sid, link, s.now(), s.Skew)
	if err != nil {
		s.mu.Lock()
		s.Counts.NoticeFailed++
		s.mu.Unlock()
		s.logf("service: notice refused: %v", err)
		return input.BadMAC, nil
	}
	s.endSession(false) // one session at a time (the old worker said its own end first)
	word, err := s.P.ShowNotice(NoticeText(g.Name, g.Rights, "en"), NoticeText(g.Name, g.Rights, "el"), NoticeMark(g.Name))
	if err != nil {
		s.mu.Lock()
		s.Counts.NoticeFailed++
		s.mu.Unlock()
		s.logf("service: notice: %v", err)
		return input.Applied, []byte("failed")
	}
	s.mu.Lock()
	s.rights, s.expiry, s.starts = g.Rights, time.Unix(g.Expiry, 0), 0
	s.session, s.link, s.box = sid, link, box
	s.mu.Unlock()
	return input.Applied, []byte(word)
}

// renew: the SERVICE verifies a renew grant of the session it registered
// (same session, link and box, kind Renew, signed by the grant key). The
// same rights move the expiry forward only. Other rights, fewer or
// more, END the registered session here and now (grant.RenewKeeps): the
// helper and the notice go, and nothing more is allowed until a new start
// grant is registered. The worker ends its session on its own check too.
// Residual: it cannot know the grant's nonce was fresh, so a compromised
// worker can replay a renew it really received, within that grant's own
// validity; it cannot make one. A worker that never forwards a renew leaves
// the record to lapse at the old expiry + Skew.
func (s *Server) renew(who *record, p []byte) (input.Result, []byte) {
	if s.Support != nil {
		return s.renewSupport(p)
	}
	if s.Product != nil {
		return s.renewProduct(who, p)
	}
	if len(p) != grant.NonceLen+grant.BoxLen+grant.WireLen {
		return input.BadBody, nil
	}
	var n [grant.NonceLen]byte
	var box [grant.BoxLen]byte
	copy(n[:], p)
	copy(box[:], p[grant.NonceLen:])
	wire := p[grant.NonceLen+grant.BoxLen:]
	s.mu.Lock()
	sid, link, rbox, had := s.session, s.link, s.box, s.rights != 0
	s.mu.Unlock()
	if !had {
		return input.NoRight, nil
	}
	if box != rbox {
		s.countRenew(false)
		return input.BadBody, nil
	}
	g, err := grant.Verify(s.GrantPub, n, s.Device, box, wire, grant.Renew, sid, link, s.now(), s.Skew)
	if err != nil {
		s.countRenew(false)
		s.logf("service: renew refused: %v", err)
		return input.BadMAC, nil
	}
	s.mu.Lock()
	if s.session != sid || s.rights == 0 { // the session ended meanwhile
		s.mu.Unlock()
		return input.NoRight, nil
	}
	if err := grant.RenewKeeps(s.rights, g.Rights); err != nil {
		s.Counts.RightsChanged++
		s.mu.Unlock()
		s.logf("service: %v", err)
		s.endSession(true) // other rights: a revoke
		return input.RightsChanged, nil
	}
	if e := time.Unix(g.Expiry, 0); e.After(s.expiry) {
		s.expiry = e
	}
	s.Counts.Renewed++
	s.mu.Unlock()
	return input.Applied, nil
}

func (s *Server) countRenew(ok bool) {
	s.mu.Lock()
	if ok {
		s.Counts.Renewed++
	} else {
		s.Counts.RenewRefused++
	}
	s.mu.Unlock()
}

// liveLocked: the registered grant has not run out (expiry + Skew, the
// worker's own slack). Under s.mu.
func (s *Server) liveLocked(who *record, now time.Time) bool {
	return !who.expiry.IsZero() && !now.After(who.expiry.Add(s.Skew))
}

// allowed: the registered session names r and its grant has not run out.
func (s *Server) allowed(who *record, r grant.Rights) input.Result {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !who.rights.Has(r) {
		return input.NoRight
	}
	if !s.liveLocked(who, now) {
		return input.Expired
	}
	return input.Applied
}

// sas: way (a). Only for a registered session whose grant names input, at
// most one in SASEvery, and only where the PC's policy lets services. The
// policy is READ at each request and never written.
func (s *Server) sas(who *record) (input.Result, []byte) {
	now := s.now()
	s.mu.Lock()
	if !who.rights.Has(grant.Input) {
		s.Counts.SASRefusedRight++
		s.mu.Unlock()
		return input.NoRight, nil
	}
	if !s.liveLocked(who, now) {
		s.Counts.SASRefusedExpired++
		s.mu.Unlock()
		return input.Expired, nil
	}
	if !s.lastSAS.IsZero() && now.Sub(s.lastSAS) < SASEvery {
		s.Counts.SASRefusedRate++
		s.mu.Unlock()
		return input.RateCapped, nil
	}
	s.lastSAS = now
	s.mu.Unlock()
	if w := s.P.SASPolicy(); w != "services" && w != "services_and_ease" {
		s.mu.Lock()
		s.Counts.SASRefusedPolicy++
		s.mu.Unlock()
		return input.SASPolicy, nil
	}
	if err := s.P.CtrlAltDel(); err != nil {
		return input.SASFailed, nil
	}
	s.mu.Lock()
	s.Counts.SASSent++
	s.mu.Unlock()
	return input.Applied, nil
}

// lock: only for a registered session whose grant names input and is no guest's, at most one in SASEvery for all together. The
// user's own helper process asks Windows (a SYSTEM process of ours does nothing in the user's place). Applied: Windows took it;
// the picture says when the lock screen stands.
func (s *Server) lock(who *record, p []byte) input.Result {
	if len(p) != 0 {
		return input.BadBody
	}
	if s.Support != nil {
		return input.NotInThisBuild // the support program says no `lock` in its hello
	}
	if r := s.allowed(who, grant.Input); r != input.Applied {
		return r
	}
	now := s.now()
	s.mu.Lock()
	if who.guest() {
		s.mu.Unlock()
		return input.NoRight
	}
	if !s.lastLock.IsZero() && now.Sub(s.lastLock) < SASEvery {
		s.mu.Unlock()
		return input.RateCapped
	}
	s.lastLock = now
	s.mu.Unlock()
	res, _ := s.helperDo(who, TLock, nil, 0)
	if res == input.ClipFailed {
		return input.InjectFailed // its words are the clipboard's
	}
	return res
}

// nudgedOn: the notice opens again when the helper answered; its body is
// passed on as it came, unread.
func (s *Server) nudgedOn(res input.Result, body []byte) (input.Result, []byte) {
	if res == input.Applied {
		s.nudge()
	}
	return res, body
}

// nudge: the notice opens again for something that arrived, at most once
// per notice.UnfoldFor (a paste every second keeps it open, it does not
// restart a process every second).
func (s *Server) nudge() {
	now := s.now()
	s.mu.Lock()
	if len(s.liveSeats()) == 0 || (!s.nudged.IsZero() && now.Sub(s.nudged) < notice.UnfoldFor) {
		s.mu.Unlock()
		return
	}
	s.nudged = now
	s.folds = now.Add(opens(len(s.liveSeats())))
	s.Counts.NoticeNudged++
	s.mu.Unlock()
	s.P.NudgeNotice()
}

// FileLeaves: a file of this PC began to go to whoever has Files. For a guest the notice opens again, as it does
// for everybody when the clipboard is read.
func (s *Server) FileLeaves() {
	s.mu.Lock()
	r := s.filesSeat()
	guest := r != nil && r.guest()
	s.mu.Unlock()
	if guest {
		s.nudge()
	}
}

// CopyLeaves: what was copied on this PC (a picture, a long text, the names of files) was read for whoever has Files, a
// member's too: the notice opens again, as when a short text is read.
func (s *Server) CopyLeaves() { s.nudge() }

// endSession: the picture ends, for everybody who is on it.
func (s *Server) endSession(revoke bool) {
	s.mu.Lock()
	h := s.help
	s.help = nil
	had := len(s.liveSeats()) != 0
	var over [][grant.SessionLen]byte
	for _, r := range s.liveSeats() {
		over = append(over, r.session)
	}
	s.rights, s.starts, s.expiry, s.nudged = 0, 0, time.Time{}, time.Time{}
	for _, r := range s.more {
		r.rights = 0
	}
	s.more, s.files, s.folds, s.stale, s.unseen = nil, 0, time.Time{}, false, false
	s.mu.Unlock()
	if h != nil {
		h.kill()
	}
	if had {
		s.P.EndNotice()
		if s.OnSessionEnd != nil {
			s.OnSessionEnd(revoke)
		}
		for _, session := range over {
			s.personEnd(session)
		}
	}
}

func (s *Server) personEnd(session [grant.SessionLen]byte) {
	if s.OnPersonEnd != nil {
		s.OnPersonEnd(session)
	}
}

// View: the session THIS service registered from a grant it verified
// itself, for the files gate: its id, link, rights and whether its grant has
// not run out. ok=false: no session.
func (s *Server) View() (session [grant.SessionLen]byte, link uint64, rights grant.Rights, live, ok bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.filesSeat()
	if r == nil || r.rights == 0 {
		return session, 0, 0, false, false
	}
	return r.session, r.link, r.rights, s.liveLocked(r, now), true
}

// ---- the helper -----------------------------------------------------------

type helper struct {
	out    io.ReadCloser
	in     io.WriteCloser
	end    func()
	frames chan helperFrame
	dead   chan struct{}
	once   sync.Once
}

type helperFrame struct {
	typ byte
	p   []byte
}

func (h *helper) kill() {
	h.once.Do(func() {
		h.end()
		h.in.Close()
		h.out.Close()
	})
}

// helperDo: one request to the helper and its answer, with these rules:
// the request must be read within HelperWait, an answer must name the id
// just sent, carry no more than budget bytes, and come within HelperWait;
// anything else ends the helper.
func (s *Server) helperDo(who *record, op byte, payload []byte, budget int) (input.Result, []byte) {
	h, res := s.ensureHelper(who)
	if h == nil {
		return res, nil
	}
	id := newID() // random: a squatter on the helper's stdout cannot pre-place the next answer
	req := binary.BigEndian.AppendUint32(nil, id)
	// The write is bounded too (found by the hostile-helper sweep): a helper
	// that does not read its stdin held this call, and with it every later
	// request of the worker (Stop, a renew, Ctrl+Alt+Del), for ever. Ending
	// the helper (its job, then our ends) is what releases the write.
	werr := make(chan error, 1)
	go func() { werr <- WriteFrame(h.in, op, append(req, payload...)) }()
	select {
	case err := <-werr:
		if err != nil {
			s.dropHelper(h, "write: "+err.Error())
			return input.ClipFailed, nil
		}
	case <-h.dead:
		s.dropHelper(h, "it ended")
		return input.ClipFailed, nil
	case <-time.After(s.helperWait()):
		s.dropHelper(h, "it did not read the request within "+s.helperWait().String())
		return input.ClipFailed, nil
	}
	select {
	case f := <-h.frames:
		if f.typ != TAnswer || len(f.p) < 5 || binary.BigEndian.Uint32(f.p) != id {
			s.dropHelper(h, "an answer to nothing it was asked")
			return input.ClipFailed, nil
		}
		r := input.Result(f.p[4])
		body := f.p[5:]
		if len(body) > budget || len(body)%2 != 0 {
			s.dropHelper(h, fmt.Sprintf("%d bytes over a budget of %d", len(body), budget))
			return input.ClipFailed, nil
		}
		if op == TClipGet && r == input.ClipTooLong && (len(body) == 0 || len(body) == clipHead) {
			if s.Support != nil {
				return r, nil // nobody asks for the long text there
			}
			return r, body
		}
		if r != input.Applied {
			return input.ClipFailed, nil
		}
		return input.Applied, body
	case <-h.dead:
		s.dropHelper(h, "it ended")
		return input.ClipFailed, nil
	case <-time.After(s.helperWait()):
		s.dropHelper(h, "no answer within "+s.helperWait().String())
		return input.ClipFailed, nil
	}
}

// ensureHelper: the session's helper, started now if it is not running and
// it was started fewer than 2 times in this session.
func (s *Server) ensureHelper(who *record) (*helper, input.Result) {
	s.mu.Lock()
	if who.rights == 0 { // the session ended while this request waited
		s.mu.Unlock()
		return nil, input.NoRight
	}
	if s.help != nil {
		h := s.help
		s.mu.Unlock()
		return h, input.Applied
	}
	if who.starts >= 2 {
		s.mu.Unlock()
		return nil, input.ClipFailed
	}
	who.starts++
	s.Counts.HelperStarts++
	s.mu.Unlock()
	out, in, end, err := s.P.StartHelper()
	if err != nil {
		if errors.Is(err, ErrNoUser) {
			return nil, input.NoUser
		}
		s.logf("service: clipboard helper: %v", err)
		return nil, input.ClipFailed
	}
	h := &helper{out: out, in: in, end: end, frames: make(chan helperFrame), dead: make(chan struct{})}
	go func() {
		defer close(h.dead)
		for {
			// at most one frame is read ahead, and only into a channel
			// nobody reads unasked: a flooding helper blocks itself.
			typ, p, err := ReadFrame(out, 5+clipHead+2*input.MaxClipUnits)
			if err != nil {
				return
			}
			select {
			case h.frames <- helperFrame{typ, p}:
			case <-time.After(s.helperWait()):
				// an unasked frame nobody took: the helper spoke out of turn
				h.kill()
				return
			}
		}
	}()
	s.mu.Lock()
	if s.Support != nil && s.Support.clipOver { // EndClipboard came while it started
		s.mu.Unlock()
		h.kill()
		return nil, input.Stopped
	}
	gone := who.rights == 0 // ... or the seat's end
	if !gone {
		s.help = h
	}
	s.mu.Unlock()
	if gone {
		h.kill()
		return nil, input.NoRight
	}
	return h, input.Applied
}

func (s *Server) dropHelper(h *helper, why string) {
	s.mu.Lock()
	if s.help == h {
		s.help = nil
	}
	s.Counts.HelperKilled++
	s.mu.Unlock()
	s.logf("service: clipboard helper ended: %s", why)
	h.kill()
}

// ErrClipTooLong: get's word for a text over input.MaxClipUnits.
var ErrClipTooLong = errors.New("svcpipe: the clipboard's text is longer than the limit")

// ServeHelper is the helper process's loop (it runs as the user): one
// request, one answer, until stdin ends. put and get do the work.
func ServeHelper(r io.Reader, w io.Writer, put func([]uint16) error, get func() ([]uint16, uint32, error)) error {
	return ServeUser(r, w, put, get, nil)
}

// ServeUser is ServeHelper for a managed PC, whose helper also locks it.
func ServeUser(r io.Reader, w io.Writer, put func([]uint16) error, get func() ([]uint16, uint32, error), lock func() error) error {
	for {
		typ, p, err := ReadFrame(r, 4+2*input.MaxClipUnits)
		if err != nil {
			return err
		}
		if len(p) < 4 {
			return ErrFrame
		}
		id := p[:4]
		res := input.Applied
		var body []byte
		switch typ {
		case TClipPut:
			u, ok := bytesUnits(p[4:])
			if !ok {
				res = input.BadBody
			} else if err := put(u); err != nil {
				res = input.ClipFailed
			}
		case TClipGet:
			u, n, err := get()
			if errors.Is(err, ErrClipTooLong) {
				res, body = input.ClipTooLong, binary.BigEndian.AppendUint32(nil, n)
			} else if err != nil {
				res = input.ClipFailed
			} else {
				body = append(binary.BigEndian.AppendUint32(nil, n), unitsBytes(u)...)
			}
		case TLock:
			if len(p) != 4 || lock == nil {
				res = input.BadBody
			} else if lock() != nil {
				res = input.InjectFailed
			}
		default:
			return ErrFrame
		}
		out := append(append(append([]byte{}, id...), byte(res)), body...)
		if err := WriteFrame(w, TAnswer, out); err != nil {
			return err
		}
	}
}
