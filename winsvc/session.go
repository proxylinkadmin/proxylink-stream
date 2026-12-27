// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"fmt"
	"time"
)

// NoSession: WTSGetActiveConsoleSessionId's answer while no session is
// attached to the console (between a sign-out and the next session).
const NoSession = 0xFFFFFFFF

// SessionPolicy bounds how often the service starts a worker because the
// console session changed.
//
// The service follows the console session: when WTSGetActiveConsoleSessionId
// changes (sign-out, fast user switch, an RDP connect or disconnect) the
// worker of the old session is told to go AT ONCE and ended LeaveWait later at
// the next look if it has not (loop.go; a stream never stays on a session
// that is no longer the console's) and a new one is started in the
// new session. Before, that start was at the next 2 s tick, every time,
// and a session change is not a death, so the restart policy counted
// nothing: a local user who can flap the console session (fast user switch
// in a loop, RDP connect and disconnect) made the service create a new SYSTEM
// process in the console session every few seconds, for as long as they
// liked, with a log line each time. That is the pattern an EDR reads as a
// restart loop.
//
// Now:
//
//   - Settle: a new worker starts only once the console session has been
//     the SAME for Settle (3 s). A session that flaps faster than that never
//     gets a worker: nothing is created at all.
//   - Free: the first Free (3) session-driven ends inside Window (1 min)
//     cost nothing more.
//   - Hold: each further one inside Window holds the next start for Hold,
//     doubling from HoldMin (15 s) up to HoldMax (5 min). Once held, EVERY
//     session-driven end holds again until Quiet has passed.
//   - Quiet: Quiet (15 min) with no session-driven end forgets it all.
//     Quiet is longer than HoldMax, so a steady flapper stays at HoldMax.
//
// Worst case under a sustained flap (measured by TestSessionWorstFlapperIsBounded,
// an attacker who moves the session the moment a worker exists): 9 starts in
// the first ten minutes (the boot one, 3 free, 5 held), then one per 5
// minutes: 31 in two hours, where the earlier rule gave about 900 an hour.
// Log lines: one per session-driven end, so the same bound.
//
// Never gives up: a session change is a person's normal act, not a fault.
// The first session the service sees needs no settling (the boot start is
// not delayed).
//
// Pure: no clock of its own, so a test drives it with any time.
type SessionPolicy struct {
	Settle, Window, Quiet, HoldMin, HoldMax time.Duration
	Free                                    int

	seen    bool
	sid     uint32
	since   time.Time
	ends    []time.Time
	lastEnd time.Time
	hold    time.Duration
	until   time.Time
}

func NewSessionPolicy() *SessionPolicy {
	return &SessionPolicy{
		Settle:  3 * time.Second,
		Window:  time.Minute,
		Quiet:   15 * time.Minute,
		HoldMin: 15 * time.Second,
		HoldMax: 5 * time.Minute,
		Free:    3,
	}
}

// Seen: the console session read at now. Call it every tick.
func (p *SessionPolicy) Seen(now time.Time, sid uint32) {
	if !p.seen {
		p.seen, p.sid, p.since = true, sid, now.Add(-p.Settle)
		return
	}
	if sid != p.sid {
		p.sid, p.since = sid, now
	}
}

// MayStart: may a worker be started now in session sid?
func (p *SessionPolicy) MayStart(now time.Time, sid uint32) bool {
	return p.seen && sid == p.sid && now.Sub(p.since) >= p.Settle && !now.Before(p.until)
}

// Ended: the service ended the worker because the session changed. Returns
// whether to write a log line, and the line.
func (p *SessionPolicy) Ended(now time.Time, from, to uint32) (bool, string) {
	if !p.lastEnd.IsZero() && now.Sub(p.lastEnd) >= p.Quiet {
		p.ends, p.hold = nil, 0
	}
	p.lastEnd = now
	keep := p.ends[:0]
	for _, t := range p.ends {
		if now.Sub(t) < p.Window {
			keep = append(keep, t)
		}
	}
	p.ends = append(keep, now)
	// Free only until the first hold: once held, every session-driven end
	// before Quiet has passed holds again (else a 5 min hold would empty the
	// 1 min window and give the flapper Free more starts each time).
	if p.hold == 0 && len(p.ends) <= p.Free {
		return true, fmt.Sprintf("service: console session %s -> %s: ending the worker; the next one starts once the session has stayed %s",
			sessionWord(from), sessionWord(to), p.Settle)
	}
	if p.hold == 0 {
		p.hold = p.HoldMin
	} else if p.hold *= 2; p.hold > p.HoldMax {
		p.hold = p.HoldMax
	}
	p.until = now.Add(p.hold)
	return true, fmt.Sprintf("service: console session %s -> %s: ending the worker; %d session changes within %s, so no new worker for %s (a flapping session does not become a restart loop)",
		sessionWord(from), sessionWord(to), len(p.ends), p.Window, p.hold)
}

// Hold: how long starts are held from now (0 when not held).
func (p *SessionPolicy) Hold(now time.Time) time.Duration {
	if now.Before(p.until) {
		return p.until.Sub(now)
	}
	return 0
}

func sessionWord(sid uint32) string {
	if sid == NoSession {
		return "none"
	}
	return fmt.Sprint(sid)
}
