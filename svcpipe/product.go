// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

// Product: what the service knows of itself on a PC the product installed (config.json, and the
// fingerprint of the device key it reads from the store).
type Product struct {
	Tunnel int64
	KeySHA string
}

// NonceLife: how long a nonce the service minted may wait for the grant signed over it. A start
// nonce is used at the notice, which the worker asks for only once its capture is ready (after
// the grant arrived within the worker's StepTimeout), so this is wider than StepTimeout. The
// grant's own validity, counted from the SERVICE's issue time, still bounds the record.
const NonceLife = 60 * time.Second

// MaxIssued: nonces outstanding at once for one seat (a start and a renew of one session, with room); past
// it the oldest is forgotten, so a worker that asks without end holds no memory.
const MaxIssued = 8

type issuedNonce struct {
	at   time.Time
	kind grant.Kind
	seat uint16
}

// MaxIssuedAll: the same for everybody together.
const MaxIssuedAll = 256

// issueNonce: the SERVICE mints the nonce the PC sends to ingest, records
// when and for which kind, and takes a grant over it ONCE (take). Before this the service took the
// nonce from the worker and counted validity from its own receipt, so any grant the worker ever
// saw replayed for ever. Product only: the older binary grant carries an absolute expiry.
func (s *Server) issueNonce(seat uint16, p []byte) (input.Result, []byte) {
	if (s.Product == nil && s.Support == nil) || len(p) != 1 || (grant.Kind(p[0]) != grant.Start && grant.Kind(p[0]) != grant.Renew) {
		return input.BadBody, nil
	}
	n, err := grant.NewNonce()
	if err != nil {
		return input.Busy, nil
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued == nil {
		s.issued = map[[grant.NonceLen]byte]issuedNonce{}
	}
	var oldest [grant.NonceLen]byte
	var oldestAt time.Time
	mine := 0
	for k, v := range s.issued {
		if now.Sub(v.at) > NonceLife {
			delete(s.issued, k)
			continue
		}
		if v.seat != seat { // one person's asking takes nobody else's away
			continue
		}
		mine++
		if oldestAt.IsZero() || v.at.Before(oldestAt) {
			oldest, oldestAt = k, v.at
		}
	}
	if mine >= MaxIssued {
		delete(s.issued, oldest)
	} else if len(s.issued) >= MaxIssuedAll {
		return input.Busy, nil
	}
	s.issued[n] = issuedNonce{at: now, kind: grant.Kind(p[0]), seat: seat}
	return input.Applied, n[:]
}

// take: the issue time of a nonce THIS service minted for kind, not used and not older than
// NonceLife. It is forgotten whatever the answer (single use: a wrong kind spends it too).
func (s *Server) take(n [grant.NonceLen]byte, kind grant.Kind, now time.Time) (time.Time, bool) {
	return s.takeFor(0, n, kind, now)
}

func (s *Server) takeFor(seat uint16, n [grant.NonceLen]byte, kind grant.Kind, now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.issued[n]
	if ok && v.seat != seat {
		return time.Time{}, false // somebody else's: it stays theirs
	}
	delete(s.issued, n)
	if !ok || v.kind != kind || now.Sub(v.at) > NonceLife || now.Before(v.at) {
		return time.Time{}, false
	}
	return v.at, true
}

// noticeProduct: the service checks the server's PLSG start grant ITSELF (the worker could say
// anything): signature, this tunnel, this device key, a nonce THIS service minted for a start and
// has not used (issueNonce), the box the worker says it sent, kind start for a PLSG2. The validity
// is counted from the service's own issue time (no stretch, no replay).
// seat: 0 for the first person of a picture, whose start ends whatever was before; else somebody who
// joins it (seats.go).
func (s *Server) noticeProduct(seat uint16, n [grant.NonceLen]byte, box [grant.BoxLen]byte, dev string, wire []byte) (input.Result, []byte) {
	if dev != s.Device {
		return input.BadBody, nil
	}
	msg, _, ok := plsg.Split(wire)
	if !ok {
		return input.BadBody, nil
	}
	pre, err := plsg.Parse(msg)
	if err != nil {
		s.countNoticeFailed("parse: " + err.Error())
		return input.BadMAC, nil
	}
	now := s.now()
	at, ok := s.takeFor(seat, n, grant.Start, now)
	if !ok {
		s.countNoticeFailed("nonce: not one this service issued for a start, used, or too old")
		return input.BadMAC, nil
	}
	g, err := plsg.Verify(s.GrantPub, wire, plsg.Expect{Tunnel: s.Product.Tunnel, KeySHA: s.Product.KeySHA, Session: pre.Session,
		Nonce: n, Box: box, Kind: grant.Start, IssuedAt: at, Now: now})
	if err != nil {
		s.countNoticeFailed(err.Error())
		return input.BadMAC, nil
	}
	r := record{seat: seat, rights: g.Rights, expiry: g.Expiry, session: g.Session, link: uint64(g.Link), box: box, who: g.Who, team: g.Team}
	if seat != 0 {
		return s.join(r)
	}
	s.endSession(false)
	word, err := s.draw([]*record{&r}, opens(1), false, false)
	if err != nil {
		s.countNoticeFailed("notice: " + err.Error())
		return input.Applied, []byte("failed")
	}
	s.mu.Lock()
	s.record = r
	s.unseen = word == noUser // also for somebody who is alone: they are named once somebody signs in
	s.mu.Unlock()
	return input.Applied, []byte(word)
}

func (s *Server) countNoticeFailed(why string) {
	s.mu.Lock()
	s.Counts.NoticeFailed++
	s.mu.Unlock()
	s.logf("service: notice refused: %s", why)
}

// renewProduct: a PLSG renew of the session the service registered: same session, link and box,
// a nonce THIS service minted for a renew and has not used (an old renew replays nothing), kind renew for a PLSG2, the same rights (other rights END the record).
// A PLSG1 session's renew carries no kind (its nonce binds it).
func (s *Server) renewProduct(who *record, p []byte) (input.Result, []byte) {
	if len(p) <= grant.NonceLen+grant.BoxLen {
		return input.BadBody, nil
	}
	var n [grant.NonceLen]byte
	var box [grant.BoxLen]byte
	copy(n[:], p)
	copy(box[:], p[grant.NonceLen:])
	wire := p[grant.NonceLen+grant.BoxLen:]
	s.mu.Lock()
	sid, link, rbox, had := who.session, who.link, who.box, who.rights != 0
	s.mu.Unlock()
	if !had {
		return input.NoRight, nil
	}
	if box != rbox {
		s.countRenew(false)
		return input.BadBody, nil
	}
	now := s.now()
	at, ok := s.takeFor(who.seat, n, grant.Renew, now)
	if !ok {
		s.countRenew(false)
		s.logf("service: renew refused: nonce not one this service issued for a renew, used, or too old")
		return input.BadMAC, nil
	}
	g, err := plsg.Verify(s.GrantPub, wire, plsg.Expect{Tunnel: s.Product.Tunnel, KeySHA: s.Product.KeySHA, Session: sid, Link: int64(link),
		Nonce: n, Box: box, Kind: grant.Renew, IssuedAt: at, Now: now})
	if err != nil {
		s.countRenew(false)
		s.logf("service: renew refused: %v", err)
		return input.BadMAC, nil
	}
	s.mu.Lock()
	if who.session != sid || who.rights == 0 {
		s.mu.Unlock()
		return input.NoRight, nil
	}
	if err := grant.RenewKeeps(who.rights, g.Rights); err != nil {
		s.Counts.RightsChanged++
		s.mu.Unlock()
		s.logf("service: %v", err)
		s.endOne(who, true)
		return input.RightsChanged, nil
	}
	if g.Expiry.After(who.expiry) {
		who.expiry = g.Expiry
	}
	s.Counts.Renewed++
	stale := s.stale || s.unseen
	s.mu.Unlock()
	if stale {
		s.redraw()
	}
	return input.Applied, nil
}
