// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Several people on one picture.
//
// A sess is the PICTURE: the capture, the encoder, the media leg, the rate, the line's silence, and it is
// also the first person's, as it always was. A seat is ONE PERSON's part of it: their grant and its
// renewals, their key, their box, their input and their answers, their files, their end. The first person
// is seat 0 and speaks untagged; whoever joins speaks inside pcctl.TypeSeat (pcctl/seat.go).
//
// With one person everything below comes down to what a session did before there were seats: their end is
// the picture's end (endSeat), and nothing is said, asked or waited for that was not before.

// SeatService is the service's side of one seat (svcpipe.SeatClient). The service checks each seat's grant
// itself and answers for each by its own rights.
type SeatService interface {
	PCService
	NonceSource
	// Files: the files connection is this seat's from now (true) or nobody's (false).
	Files(on bool) input.Result
}

// seat: one person on the picture. What it points to in the sess is the first person's.
type seat struct {
	x       *sess
	n       uint16
	session [16]byte
	key     []byte
	keyMu   sync.Mutex // the control reader reads the key while this person's end clears it
	box     [grant.BoxLen]byte
	nonce   [grant.NonceLen]byte
	wire    []byte
	link    uint64
	gs      *grantState
	svc     PCService
	notice  string
	sasWord string

	ctx    context.Context
	cancel context.CancelCauseFunc

	inputCh   chan queued
	lateCh    chan queued   // may be from a silence, or came before the go: refused
	pageLetGo atomic.Uint64 // the number of the newest release of this person's page that was queued
	releaseCh chan struct{}
	letGoCh   chan struct{} // the server's 'L'
	goCh      chan struct{}
	goOnce    sync.Once
	gone      atomic.Bool   // the server said go
	over      chan struct{} // closed once the input loop let go of this seat and its last answers are out
	inputHeld *atomic.Bool  // sess.inputHeld, for this person

	listSeq    *xfer.ListSeq
	filesSpent *xfer.SpentIDs

	svcEnd        sync.Once
	serverStopped atomic.Bool

	// under sess.seatMu
	ended    bool
	pend     *pending // a renewal's
	renewing bool     // a renewal's nonce is being asked for
	files    *filesTurn
	filesOff bool // closed by the server before they were open
}

// opening: a seat somebody asked for and which is not in yet.
type opening struct {
	*seat
	pend  *pending
	since *time.Timer // the step it is in takes too long
	gone  chan struct{}
}

// seats: the sess's part that knows who is there.
type seats struct {
	seatMu   sync.Mutex
	live     []*seat // the first person first
	opening  map[uint16]*opening
	closing  bool // run is ending: nothing more is started
	work     sync.WaitGroup
	joinCh   chan joinReq
	copyCh   chan copyReq  // the files workers' questions about a copy (copied.go)
	wake     chan struct{} // something waits for the input loop that is not on one of its own channels
	lastSeat *seat         // the seat whose end was the picture's, when the server knows it by its number
	files    *filesTurn
	hello    pcctl.Hello // what the first person was told
	hasHello atomic.Bool
	helloMu  sync.Mutex // the hello or the end: which of them goes first (sayHello, endWord)
	firstOne sync.Once
	first0   *seat
}

type joinReq struct {
	o  *opening
	ok chan bool
}

func (x *sess) poke() {
	select {
	case x.wake <- struct{}{}:
	default:
	}
}

// first: the first person's seat, made when it is first asked for: everything it needs is in the sess by then.
func (x *sess) first() *seat {
	x.firstOne.Do(func() {
		s := &seat{x: x, session: x.start.Session, key: x.key, box: x.boxP, nonce: x.nonce, wire: x.wire, link: x.link, gs: x.gs, svc: x.a.cfg.Service,
			inputCh: x.inputCh, lateCh: x.lateCh, releaseCh: x.releaseCh, inputHeld: &x.inputHeld, listSeq: &x.listSeq, filesSpent: &x.filesSpent}
		s.gone.Store(true) // the input loop starts only after the go
		s.begin()
		x.seatMu.Lock()
		if x.wake == nil { // the input loop's own tests make a bare sess
			x.wake, x.copyCh = make(chan struct{}, 1), make(chan copyReq)
		}
		x.live, x.first0 = []*seat{s}, s
		x.seatMu.Unlock()
		context.AfterFunc(s.ctx, x.poke)
	})
	return x.first0
}

func (s *seat) begin() {
	s.ctx, s.cancel = context.WithCancelCause(s.x.ctx)
	s.letGoCh, s.goCh, s.over = make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
}

func (x *sess) newSeat(n uint16, session [16]byte) *seat {
	s := &seat{x: x, n: n, session: session, svc: x.a.cfg.SeatService(n), gs: &grantState{rights: grant.View},
		inputCh: make(chan queued, queueAll), lateCh: make(chan queued, 256), releaseCh: make(chan struct{}, 1),
		inputHeld: new(atomic.Bool), listSeq: new(xfer.ListSeq), filesSpent: new(xfer.SpentIDs)}
	s.begin()
	return s
}

// hire: f runs beside the session, and run does not return before it did. false: the session is ending.
func (x *sess) hire(f func()) bool {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	return x.hireLocked(f)
}

func (x *sess) hireLocked(f func()) bool {
	if x.closing {
		return false
	}
	x.work.Add(1)
	go func() { defer x.work.Done(); f() }()
	return true
}

// everybody: who is on the picture now.
func (x *sess) everybody() []*seat {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	return append([]*seat(nil), x.live...)
}

func (x *sess) liveSeat(n uint16) *seat {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	return x.liveSeatLocked(n)
}

func (x *sess) liveSeatLocked(n uint16) *seat {
	for _, s := range x.live {
		if s.n == n {
			return s
		}
	}
	return nil
}

// endSeat: this person's part is over, for this reason. The last one's end is the picture's.
func (x *sess) endSeat(s *seat, err error) {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	if s.ended || x.ctx.Err() != nil {
		return
	}
	if len(x.live) == 1 && x.live[0] == s {
		if s.n > 0 || s.serverStopped.Load() {
			x.lastSeat = s
		}
		x.serverStopped.CompareAndSwap(false, s.serverStopped.Load())
		s.ended = true
		x.cancel(err)
		return
	}
	s.ended = true
	for i, o := range x.live {
		if o == s {
			x.live = append(append([]*seat{}, x.live[:i]...), x.live[i+1:]...)
			break
		}
	}
	s.cancel(err)
	x.a.logf("session %x: seat %d (%x) ends, %d stay: %v", x.start.Session[:4], s.n, s.session[:4], len(x.live), err)
	x.hireLocked(func() { s.finish(err) })
}

// finish: the rest of one person's end, in the order of a session's (run): the input was let go and answered,
// the files part told of it, the service, then the server.
func (s *seat) finish(err error) {
	<-s.over
	if t := s.turn(); t != nil {
		s.x.waitFiles(t)
	}
	s.serviceEnd()
	s.forgetKey()
	s.sayEnd(err)
}

func (s *seat) forgetKey() {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	clear(s.key)
}

func (s *seat) sayEnd(err error) {
	why := "ended"
	if err != nil {
		why = err.Error()
	}
	if err := s.x.cc.Write(pcctl.TypeSeat, pcctl.Seat(s.n, pcctl.TypeStop, []byte(trim(why, 200)))); err != nil {
		s.x.a.logf("session %x: the end of seat %d could not be said to the server: %v", s.x.start.Session[:4], s.n, err)
	}
}

// serviceEnd: the service hears this person's end WITH its reason, once.
func (s *seat) serviceEnd() {
	if s.svc != nil {
		s.svcEnd.Do(func() { s.svc.SessionEnd(revokeCause(context.Cause(s.ctx))) })
	}
}

func (s *seat) inputRights() bool {
	return s.gs.rightsNow()&(grant.Input|grant.ClipToPC|grant.ClipFromPC) != 0
}

// hearsState: they are told the input state, also when they only watch: whoever joins (the wire says "an `i`
// follows at once" after every joining hello), and a guest who is there first, or nobody would say that the PC
// is locked.
func (s *seat) hearsState() bool { return s.n > 0 || s.guest() }

func (s *seat) guest() bool { return s.gs.rightsNow()&grant.Guest != 0 }

// write: what this person's part says to the server.
func (s *seat) write(typ byte, p []byte) error {
	if s.n > 0 {
		return s.x.write(pcctl.TypeSeat, pcctl.Seat(s.n, typ, p))
	}
	return s.x.write(typ, p)
}

// ---- what the server says about seats ----

// connSeats: what one control connection remembers of them. Only the control reader uses it.
type connSeats struct {
	a    *Agent
	cc   *pcctl.Conn
	high uint16            // the highest number seen
	used map[[16]byte]bool // session ids ever started: the media keys come from them, so none starts twice
}

var (
	errNotGo     = errors.New("the server did not say go")
	errNoPicture = errors.New("there is no picture to join")
)

func (c *connSeats) drop(n uint16, inner byte, why string) {
	if k := c.a.C.SeatDropped.Add(1); k <= 20 || k%1000 == 0 { // a server that keeps sending does not fill the log
		c.a.logf("seat %d: message %q dropped: %s", n, inner, why)
	}
}

// message: one TypeSeat from the server. An error ends the connection (a write failed).
func (c *connSeats) message(x *sess, p []byte, fresh bool) error {
	n, inner, b, ok := pcctl.ParseSeat(p)
	if !ok {
		c.drop(0, 0, "too short")
		return nil
	}
	if inner == pcctl.TypeStart && n > 0 {
		return c.start(x, n, b)
	}
	if x == nil {
		c.drop(n, inner, "no picture")
		return nil
	}
	x.seatMu.Lock()
	o, s := x.opening[n], x.liveSeatLocked(n)
	x.seatMu.Unlock()
	if n == 0 {
		switch inner {
		case pcctl.SeatLetGo, pcctl.SeatFiles, pcctl.TypeStop:
		default:
			c.drop(n, inner, "the first person's is never wrapped, or nobody knows it")
			return nil
		}
	}
	switch {
	case o != nil:
		switch inner {
		case pcctl.TypeGrant:
			return c.startGrant(x, o, b)
		case pcctl.TypeStop:
			_, why := pcctl.ParseStop(b)
			return x.refuseSeat(o, "stopped by the server: "+trim(why, 200))
		}
		c.drop(n, inner, "the seat is not open yet")
		return nil
	case s == nil:
		c.drop(n, inner, "no such seat")
		return nil
	}
	switch inner {
	case pcctl.TypeGrant:
		c.renewGrant(x, s, b)
	case pcctl.TypeRenew:
		c.renew(x, s)
	case pcctl.TypeGo:
		s.goOnce.Do(func() { s.gone.Store(true); close(s.goCh) })
	case pcctl.TypeInput:
		s.takeInput(b, fresh && s.gone.Load())
		x.poke()
	case pcctl.TypeRelease:
		x.ic.Releases.Add(1)
		put(s.releaseCh)
		x.poke()
	case pcctl.SeatLetGo:
		put(s.letGoCh)
		x.poke()
	case pcctl.SeatFiles:
		if len(b) != 1 || b[0] > 1 {
			c.drop(n, inner, "not understood")
		} else if b[0] == 1 {
			x.openFiles(s, false)
		} else {
			x.closeFiles(s)
		}
	case pcctl.TypeStop:
		revoked, why := pcctl.ParseStop(b)
		err := fmt.Errorf("stopped by the server: %s", trim(why, 200))
		if revoked {
			err = asRevoke(err)
		}
		s.serverStopped.Store(true)
		x.endSeat(s, err)
	default:
		c.drop(n, inner, "unknown")
	}
	return nil
}

func put(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default: // one is already waiting
	}
}

func (c *connSeats) refuse(n uint16, why string) error {
	c.a.C.SeatsRefused.Add(1)
	c.a.logf("seat %d refused: %s", n, why)
	return c.cc.Write(pcctl.TypeSeat, pcctl.Seat(n, pcctl.TypeRefused, []byte(trim(why, 200))))
}

// start: somebody asks for a seat. Of a start's body only the session id counts.
func (c *connSeats) start(x *sess, n uint16, b []byte) error {
	var id [16]byte
	fresh := n > c.high
	c.high = max(c.high, n)
	switch {
	case !fresh:
		return c.refuse(n, "this seat number was used before on this connection")
	case copy(id[:], b) != len(id):
		return c.refuse(n, "start not understood")
	case c.used[id]:
		return c.refuse(n, "this session was started before")
	case x == nil || !x.hasHello.Load():
		return c.refuse(n, errNoPicture.Error())
	case c.a.leaving.Load():
		return c.refuse(n, "busy")
	}
	c.used[id] = true
	o := &opening{seat: x.newSeat(n, id), gone: make(chan struct{})}
	x.seatMu.Lock()
	full := len(x.live)+len(x.opening) >= pcctl.MaxSeats
	ending := x.ctx.Err() != nil
	ok := !full && !ending && x.hireLocked(func() { c.nonce(x, o) })
	if ok {
		o.since = time.AfterFunc(2*StepTimeout, func() { _ = x.refuseSeat(o, "no grant came in time") })
		x.opening[n] = o
	}
	x.seatMu.Unlock()
	switch {
	case ok:
		return nil
	case full:
		o.cancel(nil)
		return c.refuse(n, "busy: every seat is taken")
	}
	o.cancel(nil)
	return c.refuse(n, errNoPicture.Error())
}

// nonce: off the control reader, because the service may be busy.
func (c *connSeats) nonce(x *sess, o *opening) {
	n, err := o.svc.(NonceSource).Nonce(grant.Start)
	if err != nil {
		_ = x.refuseSeat(o, fmt.Sprintf("busy: %v: %v", errServiceNonce, err))
		return
	}
	bk, bp, err := grant.NewBox()
	if err != nil {
		_ = x.refuseSeat(o, "no box key")
		return
	}
	x.seatMu.Lock()
	in := x.opening[o.n] == o
	if in {
		o.nonce, o.box = n, bp
		o.pend = &pending{start: pcctl.Start{Session: o.session}, nonce: n, at: time.Now(), box: bk, boxP: bp}
	}
	x.seatMu.Unlock()
	if in {
		if err := o.write(pcctl.TypeNonce, nonceMsg(o.session, n, bp)); err != nil {
			x.cancel(err)
		}
	}
}

// refuseSeat: this seat does not open; once. Nothing else changes.
func (x *sess) refuseSeat(o *opening, why string) error {
	x.seatMu.Lock()
	in := x.opening[o.n] == o
	if in {
		delete(x.opening, o.n)
		o.since.Stop()
		close(o.gone)
	}
	x.seatMu.Unlock()
	if !in {
		return nil
	}
	o.cancel(nil)
	x.a.C.SeatsRefused.Add(1)
	x.a.logf("session %x: seat %d refused: %s", x.start.Session[:4], o.n, why)
	return o.write(pcctl.TypeRefused, []byte(trim(why, 200)))
}

func (c *connSeats) startGrant(x *sess, o *opening, wire []byte) error {
	x.seatMu.Lock()
	pd := o.pend
	o.pend = nil // single use, whatever happens below
	x.seatMu.Unlock()
	refuse := func(why string) error {
		c.a.C.GrantRefused.Add(1)
		return x.refuseSeat(o, why)
	}
	if pd == nil || time.Since(pd.at) > StepTimeout {
		return refuse("grant: no start is waiting for one")
	}
	g, err := c.a.verify(pd, wire, grant.Start, 0)
	if err != nil {
		return refuse(err.Error())
	}
	if g.Rights.NeedsKey() {
		if o.key, err = g.open(pd.box); err != nil {
			return refuse(err.Error())
		}
	}
	o.gs = &grantState{rights: g.Rights, expiry: g.expiry, skew: c.a.skew()}
	o.link, o.wire = g.link, append([]byte(nil), wire...)
	o.since.Stop()
	if !x.hire(func() { x.join(o) }) {
		return x.refuseSeat(o, errNoPicture.Error())
	}
	return nil
}

// join: the grant is good here. Now the service checks it and the notice names this person too; only then
// they are on the picture, and only after the server's go anything of theirs goes in.
func (x *sess) join(o *opening) {
	s := o.seat
	s.notice = s.svc.SessionStart(s.nonce, s.box, x.a.cfg.Device, s.wire)
	if s.notice != "shown" && s.notice != "no_user" && !x.a.cfg.NoticeOptional {
		s.serviceEnd() // it may have registered them all the same, later than we waited
		clear(s.key)
		_ = x.refuseSeat(o, fmt.Sprintf("the notice could not be shown on the PC (%s)", s.notice))
		return
	}
	s.sasWord = s.svc.SASPolicy()
	r := joinReq{o: o, ok: make(chan bool, 1)}
	in := false
	select {
	case x.joinCh <- r:
		in = <-r.ok
	case <-o.gone:
	case <-x.ctx.Done():
	}
	if !in {
		s.serviceEnd()
		clear(s.key)
		_ = x.refuseSeat(o, errNoPicture.Error()) // nothing when it was refused or stopped meanwhile
		return
	}
	x.a.C.SeatsJoined.Add(1)
	x.a.logf("session %x: seat %d (%x) is in, rights %s", x.start.Session[:4], s.n, s.session[:4], s.gs.rightsNow())
	t := time.NewTimer(StepTimeout)
	defer t.Stop()
	select {
	case <-s.goCh:
	case <-t.C:
		x.endSeat(s, errNotGo)
	case <-s.ctx.Done():
	}
}

// admit (input loop): the opening becomes a seat, unless its time is over.
func (x *sess) admit(o *opening) bool {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	if x.opening[o.n] != o || x.ctx.Err() != nil || x.closing {
		return false
	}
	delete(x.opening, o.n)
	x.live = append(x.live, o.seat)
	context.AfterFunc(o.ctx, x.poke)
	return true
}

// renew: the server asks for a nonce for this seat's renewal. One at a time: a seat that asks for many
// takes nothing from another.
func (c *connSeats) renew(x *sess, s *seat) {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	if s.renewing {
		return // that one's nonce is on its way
	}
	s.renewing = x.hireLocked(func() {
		n, err := s.svc.(NonceSource).Nonce(grant.Renew)
		x.seatMu.Lock()
		s.renewing = false
		ok := err == nil && !s.ended
		if ok {
			s.pend = &pending{start: pcctl.Start{Session: s.session}, nonce: n, at: time.Now(), boxP: s.box, renew: true}
		}
		x.seatMu.Unlock()
		if err != nil {
			// no renew this time: the grant runs out at its own expiry unless the next works
			x.a.logf("session %x: seat %d: renew skipped: %v", x.start.Session[:4], s.n, err)
		}
		if ok {
			if err := s.write(pcctl.TypeNonce, nonceMsg(s.session, n, s.box)); err != nil {
				x.cancel(err)
			}
		}
	})
}

func (c *connSeats) renewGrant(x *sess, s *seat, wire []byte) {
	x.seatMu.Lock()
	pd := s.pend
	s.pend = nil
	x.seatMu.Unlock()
	if pd == nil || time.Since(pd.at) > StepTimeout {
		c.a.C.GrantRefused.Add(1)
		c.drop(s.n, pcctl.TypeGrant, "no renewal is waiting for one")
		return
	}
	s.takeRenew(pd, wire)
}

// takeRenew: a renewal of this person's grant. One that does not verify, or that names other rights, ends
// this person's part and nobody else's.
func (s *seat) takeRenew(pd *pending, wire []byte) {
	x := s.x
	g, err := x.a.verify(pd, wire, grant.Renew, s.link)
	if err != nil {
		// A renew that does not verify ends the session: its old
		// grant runs out anyway, and input stops at that time.
		x.a.C.GrantRefused.Add(1)
		x.endSeat(s, asRevoke(fmt.Errorf("renew refused: %w", err)))
		return
	}
	// The service checks the same grant itself and ends its own
	// record on other rights: it is handed every renew that
	// verified here, whatever the rights say.
	x.line.proved(pd.at) // the grant answers a nonce sent after that (silence.go)
	s.renewToService(pd.nonce, pd.boxP, wire)
	if err := s.renewed(g); err != nil {
		// Other rights END the session; the page connects
		// again and the authorise step gives a new start grant.
		x.a.C.RightsChanged.Add(1)
		x.endSeat(s, err)
	}
}

// ---- files: one seat's at a time ----

// filesTurn: one seat has the files connection until ctx ends; done = it is really closed.
type filesTurn struct {
	s      *seat
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func (t *filesTurn) closed() bool { return t.ctx.Err() != nil }

func (s *seat) turn() *filesTurn { s.x.seatMu.Lock(); defer s.x.seatMu.Unlock(); return s.files }

// openFiles: never while another seat's is open. first: the first person's opens with the session, and the
// service has it as theirs from the start.
func (x *sess) openFiles(s *seat, first bool) {
	if !s.filesWanted() {
		x.a.logf("session %x: seat %d has no files", x.start.Session[:4], s.n)
		return
	}
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	before := x.files
	if before != nil && !before.closed() {
		if before.s != s {
			x.a.logf("session %x: files stay with seat %d, seat %d asked", x.start.Session[:4], before.s.n, s.n)
		}
		return
	}
	t := &filesTurn{s: s, done: make(chan struct{})}
	t.ctx, t.cancel = context.WithCancel(s.ctx)
	svc, _ := s.svc.(SeatService)
	if svc == nil && x.a.cfg.SeatService != nil {
		svc = x.a.cfg.SeatService(s.n)
	}
	if x.closing {
		return
	}
	x.files, s.files = t, t
	if first && s.filesOff {
		t.cancel() // the 'F 0' was quicker than the opening: it closes at once, and the service hears it
	}
	go func() { // not hired: run waits for it for filesEndWait and no longer
		defer close(t.done)
		defer t.cancel()
		if before != nil {
			<-before.done
		}
		if !first {
			if svc == nil || t.closed() {
				return
			}
			if r := svc.Files(true); r != input.Applied {
				x.a.logf("session %x: the service gives seat %d no files: %s", x.start.Session[:4], s.n, r)
				return
			}
		}
		s.filesLoop(t.ctx)
		if s.ctx.Err() == nil && svc != nil {
			svc.Files(false) // at the person's end the service hears that instead, with its reason
		}
	}()
}

func (x *sess) closeFiles(s *seat) {
	x.seatMu.Lock()
	defer x.seatMu.Unlock()
	if s.files != nil {
		s.files.cancel()
	}
	s.filesOff = s.files == nil
}

func (x *sess) waitFiles(t *filesTurn) {
	select {
	case <-t.done:
	case <-time.After(x.filesEndWait()):
		x.a.logf("session %x: the files part did not end within %s", x.start.Session[:4], x.filesEndWait())
	}
}
