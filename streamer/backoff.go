// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import "time"

// Reconnect schedule. Before it, the wait doubled after EVERY
// connection that lived under a minute, whether or not it had come up, up to
// a minute, and the jitter put the actual wait between half and one and a
// half times that: after a few short relay sessions a PC waited up to 90 s
// (88 s measured on a test PC) before it dialled a relay
// that had long been back.
//
// Now:
//   - A connection that came up and stayed up StableAfter (10 s) or longer
//     resets the schedule: the first dial after it is 1 to 2 s away. A relay
//     restart drops connections that were up, so every PC is back within 2 s
//     of the relay being back, if the relay was back that fast.
//   - Every failed dial or handshake, and every connection that ended within
//     StableAfter, doubles the ceiling: 2, 4, 8, then 15 s (Max).
//   - The wait is uniform between half the ceiling and the ceiling ("equal
//     jitter"): never under half, so a PC never redials at once; spread over
//     half the ceiling, so PCs that lost the same relay at the same instant
//     do not come back at the same instant.
//
// The bounds: while a relay is down a PC tries again at most every 15 s
// (worst case: the relay is back 15 s before it next notices). The load on a
// relay that comes back to N waiting PCs is spread over 7.5 s at the
// ceiling, N/7.5 handshakes a second at most on average (1,000 PCs: about 130
// a second, each an Ed25519 verify and an X25519; under a few percent of one
// core). After a restart that the relay survives quickly, N handshakes
// spread over 1 s. While the relay is down each PC costs it one refused TCP
// connection per 7.5 to 15 s. A relay that accepts and then drops a PC at
// once (a bug, an overload) does not get a tight loop: such connections do
// not reset the schedule.
//
// EARLY CLOSES BY THE PEER. The schedule above knows "failed" and "was up
// 10 s", not "the server ended it". Two honest loops redialled every 7.5 to 15 s for ever:
// (a) a server that refuses what this streamer says (a status word it does not parse: it ends
// the connection at the first keep-alive), and (b) two streamers with one device key on a PC (the
// server keeps the newer connection and ends the older; they evict each other, and neither is
// ever old enough to be offered). So:
//   - A connection that the PEER closed (EOF or a reset: peerClosed) within EarlyWithin (60 s,
//     the healthy mark) of its handshake is an early close. They are counted in a row; only a
//     connection that lived EarlyWithin or longer sets the count back to 0. A failed dial, a
//     timeout or any other loss neither counts nor resets.
//   - From the EarlyAfter-th (3rd) in a row the wait after an early close has its own ceiling:
//     EarlyMin (1 min), doubling with each further one to EarlyMax (15 min), same jitter (half
//     the ceiling to the ceiling). In such a loop a PC ends at one dial per 7.5 to 15 minutes.
//   - Everything else keeps the schedule above: a dial that fails, a connection that was lost
//     (not closed by the peer), a close by the peer after a healthy life (a relay restart:
//     1 to 2 s). Also while the early count is high: only the wait right AFTER an early close
//     is the slow one.
//
// The cost: a relay that restarts three times in a row, each time under a minute after the PCs
// came back, sends them to 30 to 60 s, then minutes. They are quick again after the first
// connection that lives a minute.
//
// HANDSHAKES THE SERVER REFUSES. A device the server does not know
// (deleted there, uninstalled on the server, a key that is not the enrolled one) has its
// connection closed during the handshake: a failed handshake, which the schedule above redials
// every 7.5 to 15 s for ever, each dial a registry lookup on the server, until somebody visits the
// PC. So: a handshake during which the PEER closed the connection is counted in a row, and from
// the RefusedAfter-th (10th: DefaultRefusedAfter) the wait after one follows the same slow
// ceiling as an early close (EarlyMin, doubling to EarlyMax, same jitter). Why the 10th and not
// the 3rd as for early closes: ingest closes a connection unread both for a device it does not
// know AND while it cannot ask the ProxyLink server, and the PC cannot tell the two apart. Nine refusals on
// the quick schedule are about 1 to 2 minutes (1-2, 2-4, 4-8 s, then six of 7.5-15 s: 52 to
// 104 s), so a short server outage or an ingest restart does not send the whole fleet to
// minutes. In the end one dial per 7.5 to 15 min, never
// none (the device can be enrolled again on the server, and a refusal can be the server's own
// mistake for the whole fleet: the ceiling bounds that recovery at 15 min). Any connection that
// comes up sets the count back to 0. A dial that fails, and a handshake that timed out or failed
// in any other way (a slow link, a relay that is restarting), neither count nor reset: quick.
const (
	DefaultBackoffMin  = 2 * time.Second
	DefaultBackoffMax  = 15 * time.Second
	DefaultStableAfter = 10 * time.Second

	DefaultEarlyWithin = 60 * time.Second
	DefaultEarlyAfter  = 3
	DefaultEarlyMin    = time.Minute
	DefaultEarlyMax    = 15 * time.Minute

	// DefaultRefusedAfter: the refused handshake in a row from which the slow ceiling applies.
	DefaultRefusedAfter = 10
)

// Backoff is the schedule above. Not safe for concurrent use (one dial loop).
type Backoff struct {
	Min, Max, StableAfter time.Duration
	// Rand returns a number in [0, n); math/rand in the agent, fixed in tests.
	Rand func(n int64) int64
	ceil time.Duration

	// Early closes by the peer (above). EarlyAfter 0 = this rule is off.
	EarlyWithin, EarlyMin, EarlyMax time.Duration
	EarlyAfter                      int
	early                           int
	slow                            time.Duration
	// handshakes in a row during which the peer closed the connection, and their slow ceiling.
	// RefusedAfter 0 = that rule is off.
	RefusedAfter int
	refused      int
	rslow        time.Duration
}

// NextRefused is Next for a handshake during which the PEER closed the connection (above).
func (b *Backoff) NextRefused() time.Duration {
	wait := b.Next(0)
	if b.RefusedAfter <= 0 {
		return wait
	}
	b.refused++
	if b.refused < b.RefusedAfter {
		return wait
	}
	if b.rslow == 0 {
		b.rslow = b.EarlyMin
	} else if b.rslow *= 2; b.rslow > b.EarlyMax {
		b.rslow = b.EarlyMax
	}
	half := b.rslow / 2
	return half + time.Duration(b.Rand(int64(b.rslow-half)+1))
}

// Refused: handshakes in a row the peer closed, and the slow ceiling in force (0: not yet).
func (b *Backoff) Refused() (inARow int, ceiling time.Duration) { return b.refused, b.rslow }

// NextEnded is Next for a connection whose end is known: byPeer says the PEER closed it
// (peerClosed), as opposed to a failed dial, a timeout or a loss.
func (b *Backoff) NextEnded(upFor time.Duration, byPeer bool) time.Duration {
	wait := b.Next(upFor)
	if upFor > 0 {
		b.refused, b.rslow = 0, 0 // the server took this device's handshake
	}
	if b.EarlyAfter <= 0 {
		return wait
	}
	switch {
	case upFor >= b.EarlyWithin:
		b.early, b.slow = 0, 0
	case byPeer && upFor > 0:
		b.early++
		if b.early < b.EarlyAfter {
			break
		}
		if b.slow == 0 {
			b.slow = b.EarlyMin
		} else if b.slow *= 2; b.slow > b.EarlyMax {
			b.slow = b.EarlyMax
		}
		half := b.slow / 2
		return half + time.Duration(b.Rand(int64(b.slow-half)+1))
	}
	return wait
}

// Early: how many connections in a row the peer closed early, and the slow ceiling in force
// after the next one (0: not yet). For the log.
func (b *Backoff) Early() (inARow int, ceiling time.Duration) { return b.early, b.slow }

// Next returns the wait before the next dial. upFor is how long the
// connection that just ended had been up after its handshake (0: the dial or
// the handshake failed).
func (b *Backoff) Next(upFor time.Duration) time.Duration {
	switch {
	case b.ceil == 0 || (upFor > 0 && upFor >= b.StableAfter):
		b.ceil = b.Min
	default:
		b.ceil *= 2
		if b.ceil > b.Max {
			b.ceil = b.Max
		}
	}
	half := b.ceil / 2
	return half + time.Duration(b.Rand(int64(b.ceil-half)+1))
}

// Ceiling is the current ceiling (for the log).
func (b *Backoff) Ceiling() time.Duration { return b.ceil }
