// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/notice"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// Several people on one managed PC. The service keeps one record for each, from
// the grant it checked itself, and answers each for their own rights. The
// notice names all of them, from those records and never from the worker's word.
//
//	worker -> service   's' id(4) | seat(2) | type(1) | that request as it is for one person
//
// Everything a person asks for or does wrong costs them and nobody else: their
// nonces, their renewals, their helper starts, their end.

const (
	TSeat  = 's'
	TFiles = 'F' // only inside a TSeat: 1 = the files gate answers for this seat, 0 = for nobody
)

// noUser: ShowNotice's and ChangeNotice's word when nobody is signed in: nothing stands on the screen.
const noUser = "no_user"

// nobody: Server.files when no seat has Files.
const nobody = -1

func isClip(typ byte, p []byte) bool { return clipKind(typ, p) != 0 }

// clipKind: which request of the clipboard's this is, whoever asks; 0: none.
func clipKind(typ byte, p []byte) byte {
	if typ == TSeat && len(p) >= 3 {
		typ = p[2]
	}
	if typ == TClipPut || typ == TClipGet || typ == TClipFiles {
		return typ
	}
	return 0
}

// ---- the worker's side ----

// SeatClient asks for one person.
type SeatClient struct {
	c *Client
	n uint16
}

// Seat: the requests of seat n (from 1 up; seat 0 is Client itself, but for Files).
func (c *Client) Seat(n uint16) *SeatClient { return &SeatClient{c, n} }

func (s *SeatClient) ask(typ byte, p []byte) (input.Result, []byte) {
	return s.c.ask(TSeat, append(append(binary.BigEndian.AppendUint16(nil, s.n), typ), p...))
}

func (s *SeatClient) Nonce(kind grant.Kind) (n [grant.NonceLen]byte, err error) {
	return asNonce(s.ask(TNonce, []byte{byte(kind)}))
}

func (s *SeatClient) SessionStart(n [grant.NonceLen]byte, box [grant.BoxLen]byte, device string, wire []byte) string {
	return asWord(s.ask(TNotice, startBody(n, box, device, wire)))
}
func (s *SeatClient) SessionEnd(revoke bool) { s.ask(TEnd, []byte{b2b(revoke)}) }
func (s *SeatClient) Renew(n [grant.NonceLen]byte, box [grant.BoxLen]byte, wire []byte) input.Result {
	r, _ := s.ask(TRenew, renewBody(n, box, wire))
	return r
}
func (s *SeatClient) SAS() input.Result  { r, _ := s.ask(TSAS, nil); return r }
func (s *SeatClient) Lock() input.Result { r, _ := s.ask(TLock, nil); return r }
func (s *SeatClient) SASPolicy() string  { return s.c.SASPolicy() }
func (s *SeatClient) ClipPut(u []uint16) input.Result {
	r, _ := s.ask(TClipPut, unitsBytes(u))
	return r
}
func (s *SeatClient) ClipFiles(what byte, paste, count uint32) input.Result {
	r, _ := s.ask(TClipFiles, clipFilesBody(what, paste, count))
	return r
}
func (s *SeatClient) ClipGet() ([]uint16, uint32, input.Result) { return asClip(s.ask(TClipGet, nil)) }

// Files: the files gate answers for this seat from now on, or for nobody. Busy:
// another seat has it.
func (s *SeatClient) Files(on bool) input.Result {
	r, _ := s.ask(TFiles, []byte{b2b(on)})
	return r
}

// ---- the service's side ----

// Notice: what stands on the screen while several people, or a guest, are in.
type Notice struct {
	EN, EL         string        // the sentence
	MarkEN, MarkEL string        // folded
	Open           time.Duration // it begins open, for this long; 0 = it begins folded
	Again          time.Duration // a click on the mark opens it for this long
	Left           bool          // because somebody left: one the person at the PC closed stays closed
}

// ManyPeople: a Platform that can put a new notice in the place of the one that
// stands. The new one is on the screen before the old one goes; on an error the
// old one still stands. word is ShowNotice's. A notice the person at the PC
// closed is not brought back by somebody's leaving (n.Left).
type ManyPeople interface {
	ChangeNotice(n Notice) (word string, err error)
}

var errNoMany = errors.New("this service cannot show a notice for several people")

func (r *record) guest() bool { return r.rights.Has(grant.Guest) }

// liveSeats: everybody who is registered, the first person first (under mu).
func (s *Server) liveSeats() []*record {
	var l []*record
	if s.rights != 0 {
		l = append(l, &s.record)
	}
	return append(l, s.more...)
}

func (s *Server) seatOf(n uint16) *record {
	for _, r := range s.more {
		if r.seat == n {
			return r
		}
	}
	return nil
}

func (s *Server) filesSeat() *record {
	switch s.files {
	case 0:
		return &s.record
	case nobody:
		return nil
	}
	return s.seatOf(uint16(s.files))
}

func (s *Server) seatHandle(p []byte) (input.Result, []byte) {
	if s.Product == nil || len(p) < 3 {
		return input.BadBody, nil
	}
	n, typ, p := binary.BigEndian.Uint16(p), p[2], p[3:]
	s.mu.Lock()
	who := s.seatOf(n)
	if n == 0 {
		who = &s.record
	}
	s.mu.Unlock()
	switch typ {
	case TNonce:
		return s.issueNonce(n, p)
	case TNotice:
		nonce, box, dev, wire, ok := parseStart(p)
		if n == 0 || !ok {
			return input.BadBody, nil
		}
		return s.noticeProduct(n, nonce, box, dev, wire)
	case TFiles, TRenew, TEnd, TSAS, TLock, TClipPut, TClipFiles, TClipGet:
		if who == nil {
			return input.NoRight, nil
		}
		if typ == TFiles {
			return s.giveFiles(who, p), nil
		}
		return s.handle(who, typ, p)
	}
	return input.BadBody, nil
}

// join: somebody more. Their notice stands before they count as in; when it
// cannot be shown they are refused and the one before them still stands.
func (s *Server) join(r record) (input.Result, []byte) {
	s.mu.Lock()
	all := s.liveSeats()
	res := input.Applied
	switch {
	case len(all) == 0:
		res = input.NoRight // there is no picture to join
	case len(all) >= pcctl.MaxSeats:
		res = input.Busy
	}
	for _, o := range all {
		if o.seat == r.seat || o.session == r.session {
			res = input.Replay
		}
	}
	s.mu.Unlock()
	if res != input.Applied {
		s.countNoticeFailed("a seat: " + res.String())
		return res, nil
	}
	all = append(all, &r)
	word, err := s.draw(all, opens(len(all)), true, false)
	if err != nil {
		s.countNoticeFailed("notice for one person more: " + err.Error())
		return input.Applied, []byte("failed")
	}
	s.mu.Lock()
	s.more = append(s.more, &r)
	s.stale, s.unseen = false, word == noUser
	s.mu.Unlock()
	return input.Applied, []byte(word)
}

// endOne: one person's end. The last one's is the picture's.
func (s *Server) endOne(who *record, revoke bool) {
	s.mu.Lock()
	others := 0
	for _, r := range s.liveSeats() {
		if r != who {
			others++
		}
	}
	if others == 0 {
		s.mu.Unlock()
		s.endSession(revoke)
		return
	}
	had, session := who.rights != 0, who.session
	hadFiles := had && s.filesSeat() == who
	who.rights, who.expiry, who.starts = 0, time.Time{}, 0
	for i, r := range s.more {
		if r == who {
			s.more = append(append([]*record{}, s.more[:i]...), s.more[i+1:]...)
			break
		}
	}
	if hadFiles {
		s.files = nobody
	}
	var h *helper // the clipboard's helper stays only while somebody may use it
	if clip := grant.ClipToPC | grant.ClipFromPC; true {
		used := false
		for _, r := range s.liveSeats() {
			used = used || r.rights&clip != 0
		}
		if !used {
			h, s.help = s.help, nil
		}
	}
	s.mu.Unlock()
	if h != nil {
		h.kill()
	}
	if hadFiles && s.OnSessionEnd != nil {
		s.OnSessionEnd(revoke)
	}
	if had {
		s.personEnd(session)
		s.redraw()
	}
}

// giveFiles: Files belong to one seat at a time.
func (s *Server) giveFiles(who *record, p []byte) input.Result {
	if len(p) != 1 || p[0] > 1 {
		return input.BadBody
	}
	s.mu.Lock()
	has := s.filesSeat()
	if p[0] == 0 {
		mine := has == who
		if mine {
			s.files = nobody
		}
		s.mu.Unlock()
		if mine && s.OnSessionEnd != nil {
			s.OnSessionEnd(false)
		}
		return input.Applied
	}
	defer s.mu.Unlock()
	if !who.rights.FilesUsable() {
		return input.NoRight
	}
	if has != nil && has != who && has.rights.FilesUsable() {
		return input.Busy
	}
	s.files = int(who.seat)
	return input.Applied
}

// ---- the notice ----

// OpenMost: a notice never stays open longer by itself, however many people it names.
const OpenMost = 12 * time.Second

// opens: how long the notice for n people is open: 2 s more for each beyond the first.
func opens(n int) time.Duration {
	return min(notice.UnfoldFor+time.Duration(max(n, 1)-1)*2*time.Second, OpenMost)
}

// draw shows the notice for these people. change: one stands already. left: because somebody left.
func (s *Server) draw(all []*record, open time.Duration, change, left bool) (word string, err error) {
	people := make([]Person, len(all))
	for i, r := range all {
		people[i] = Person{Who: r.who, Team: r.team, Rights: r.rights}
	}
	n := NoticeOf(people)
	n.Open, n.Again, n.Left = open, opens(len(all)), left
	if !change && len(people) == 1 && !all[0].guest() {
		word, err = s.P.ShowNotice(n.EN, n.EL, n.MarkEN) // one member alone: as it always was
	} else if m, ok := s.P.(ManyPeople); ok {
		word, err = m.ChangeNotice(n)
	} else {
		err = errNoMany
	}
	if err == nil {
		s.mu.Lock()
		s.folds = s.now().Add(open)
		s.mu.Unlock()
	}
	return word, err
}

// redraw: somebody left, or nobody was signed in to see the last one. An open notice is corrected for the time it has left,
// a folded one stays folded. When it cannot be drawn, the old one stands (it
// names one person too many) and the next renewal tries again.
func (s *Server) redraw() {
	s.mu.Lock()
	all := s.liveSeats()
	rest, left := s.folds.Sub(s.now()), true
	unseen := s.unseen
	if unseen { // somebody may have signed in since: for them it is new, and none stands that it would change
		rest, left = opens(len(all)), false
	}
	s.mu.Unlock()
	if len(all) == 0 {
		return
	}
	word, err := s.draw(all, max(rest, 0), !unseen, left)
	if err != nil {
		s.countNoticeFailed("notice after somebody left: " + err.Error())
	}
	s.mu.Lock()
	s.stale = err != nil
	if err == nil {
		s.unseen = word == noUser
	}
	s.mu.Unlock()
}
