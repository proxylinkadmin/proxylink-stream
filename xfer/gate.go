// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

// The order in which the PC looks at a signed transfer.
// ActionOutcome's list is proof that nothing happened only if
// one transfer id has ONE answer that says so:
//
//   - the FIRST delivery of an id spends it for the whole session, whatever the
//     answer;
//   - the id is looked up BEFORE everything that can change with time (the
//     grant, the rights, the slot, the desktop, the hold, the user).
//
// Otherwise a second delivery could say expired of an action that was done, or
// do the action after an expired. The worker and the service both go through
// deliver, so neither can put a check that changes in front of the id.

// SpentIDs: the transfer ids a session has seen. It belongs to the SESSION: a
// Worker is new on every files connection and must be given its session's. The
// zero value is ready.
//
// With several people on a PC Files go from one session to another and back,
// so the ids of the last SpentSessions sessions are kept: a transfer of the
// first one is not new because a second one had Files in between.
type SpentIDs struct {
	mu       sync.Mutex
	sessions []spentSession // the newest last
}

type spentSession struct {
	id  [16]byte
	ids map[uint64]bool
}

// SpentSessions: more than there can be people on one PC, with room for those who came and went.
const SpentSessions = 32

// Take spends id: true for its first delivery in this session, false for every
// later one. Another session has its own ids.
func (s *SpentIDs) Take(session [16]byte, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := len(s.sessions) - 1
	for at >= 0 && s.sessions[at].id != session {
		at--
	}
	if at < 0 {
		if len(s.sessions) == SpentSessions {
			s.sessions = append([]spentSession{}, s.sessions[1:]...)
		}
		s.sessions = append(s.sessions, spentSession{session, map[uint64]bool{}})
		at = len(s.sessions) - 1
	}
	ids := s.sessions[at].ids
	if ids[id] {
		return false
	}
	ids[id] = true
	return true
}

// sameAnswer: what the PC says of these bytes at ANY time in this session:
// not_this, fields or ok. (bad_auth and bad_frame come before it: such bytes
// name no id.)
func sameAnswer(t Transfer, device string, link uint64, session [16]byte) Result {
	if err := t.Check(device, link, session); errors.Is(err, ErrNotThis) {
		return NotThis
	} else if err != nil || !pcActsOn(t.Dir) {
		return Fields
	}
	return refusedHere(t)
}

// deliver: the gate's answer to one delivery of a verified transfer; ok: go
// on. same is sameAnswer's. changing: everything that can change with time, in
// GateOrder's order; it is asked only on the id's first delivery.
func deliver(spent *SpentIDs, t Transfer, same Result, changing ...func() Result) Result {
	if same == NotThis {
		return NotThis // not an id of this session: nothing of ours to spend
	}
	first := spent.Take(t.Session, t.ID)
	if same != OK {
		return same
	}
	if !first {
		return Replayed
	}
	for _, check := range changing {
		if r := check(); r != OK {
			return r
		}
	}
	return OK
}

// GateCheck: one look the PC takes at a transfer before it hands it over.
type GateCheck struct {
	Check string   `json:"check"`
	Words []string `json:"words"`
	// CanChange: the same bytes can get another answer later, so the check
	// comes after the id.
	CanChange bool `json:"can_change"`
}

// GateOrder: the checks in their order (batch.json, gate_order). A new check
// that can change goes after "id"; the tests drive the worker and the service
// through every such row, in both orders.
func GateOrder() []GateCheck {
	w := func(rs ...Result) (out []string) {
		for _, r := range rs {
			out = append(out, r.String())
		}
		return out
	}
	return []GateCheck{
		{"signature", w(BadFrame, BadAuth), false},
		{"this_session", w(NotThis), false},
		{"fields", w(Fields), false},
		{"id", w(Replayed), false},
		{"rights", w(NoRight), true},
		{"grant", w(Expired), true},
		{"slot", w(Busy), true},
		{"desktop", w(Locked), true},
		{"first_picture", w(Locked), true},
		{"hold", w(WaitingForClick), true},
		{"user", w(NoUser, SessionEnded), true},
		{"held_too_long", w(Busy), true}, // ActionHoldMax: a make-folder, a rename, a delete
	}
}

// The clocks of an action. Each side
// waits longer than the one it waits for, so a true ok still finds its row.
const (
	// ActionHoldMax: the PC does not START a rename or a delete it has held for
	// longer, counted from when its frame came off the connection: busy.
	ActionHoldMax = 30 * time.Second
	// ActionRunMax: the acting process answers within this.
	ActionRunMax = 30 * time.Second
	// ActionEndWait: ingest, from when it begins the write to the PC; then
	// helper_failed by ingest. The page waits as long before it says "not known".
	ActionEndWait = 75 * time.Second
	// ingest's three tries of done for an action
	ActionDoneTries = 3
	ActionDoneTry   = 10 * time.Second // the longest one try may take
	ActionDonePause = 5 * time.Second  // between two tries
	// ActionCloseAfter: the ProxyLink server closes a row without an end as not known, from
	// when it signed; never sooner.
	ActionCloseAfter = 180 * time.Second
)

// heldTooLong is the last look before an action starts: came
// is when its frame came off the connection. A copy has no such clock.
func heldTooLong(dir byte, came time.Time) Result {
	if dir != Up && dir != Down && time.Since(came) > ActionHoldMax {
		return Busy
	}
	return OK
}

// withHeld: the pipe's 'M' and 'X': how long the worker has held the transfer,
// then its signed bytes. A length of time and not a moment: the two processes
// share no clock that cannot be set.
func withHeld(came time.Time, wire []byte) []byte {
	return append(addHeld(make([]byte, 4), time.Since(came)), wire...)
}

// addHeld adds d to the time a payload of withHeld begins with.
func addHeld(p []byte, d time.Duration) []byte {
	ms := uint64(binary.BigEndian.Uint32(p)) + uint64(max(d, 0)/time.Millisecond)
	binary.BigEndian.PutUint32(p, uint32(min(ms, math.MaxUint32)))
	return p
}
