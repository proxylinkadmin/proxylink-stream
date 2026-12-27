// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// A silent server.
//
// Before, the PC ended a session, and its control connection, after 5 s without a word from the
// server (pcctl.SessionDead). Ordinary Wi-Fi loss starves one TCP connection that long, and while
// the PC's uplink alone is dead the server's TCP gets no acknowledgements and sends nothing new
// either. The server tolerates 15 s of the PC's silence; now the PC tolerates the same of the
// server's. Two things must not be lost:
//
//   - a capture never outlives a silent server: the bound is SessionQuiet instead of 5 s.
//   - input stops within 5 s of losing the server, also when a revoke cannot reach the PC:
//     InputQuiet stays 5 s. Every held key and button is let go, and nothing is applied.
//
// When the line comes back, TCP delivers what was typed blind during the silence in one burst. The
// 5 s end used to drop it; line does now. A message does not say how old it is, but the server's
// keep-alives do: in a session it writes one every pcctl.SessionAlive and never more often, and the
// connection keeps the order. So each keep-alive that arrived says when the server began to count, at the
// latest: its arrival minus its number of periods. The SMALLEST such value of the last lineMemory comes
// from the keep-alive that was least late, and what stands behind keep-alive n was sent at least n-2
// periods after it (the session may have begun just before one was due, and a ticker may hold one back
// and give two close together). Input is applied again
// once that earliest moment is after the line came back, so that nothing typed in the silence is
// applied, and at most InputFresh ago, so that a line that is still far behind does not count as
// back. On a line that catches up at once that takes 2 to 3 s.
//
// Never the last word before the silence alone: when that word was itself late,
// all that was typed blind looked younger by as much, and short stalls in a row added up without limit.
//
// A keep-alive the server did not write (it stood still itself) makes what arrives look OLDER, so
// input stays off, never on, until the ones from before it are older than lineMemory: that is why the
// whole session is not remembered. A verified renew ends that, but only when the nonce its grant answers was
// given out after the line came back: the grant proves "sent after that nonce" and nothing more, and the
// nonce may be up to StepTimeout old, so from before or during the silence.
//
// ⚠️ What is left, and accepted: a line that was late without a break for the whole of lineMemory.
// No keep-alive in it was on time, so what was typed blind looks younger by the least of their delays.
//
// ⚠️ This depends on the server writing keep-alives no more often than pcctl.SessionAlive (one
// constant, pinned in both repos). A server that wrote them faster would make old input look fresh.
//
// The release at InputQuiet is noted as input.ReasonServerRelease, which the key log writes as
// "server_release", as if the server had asked for it. A word of its own would change package input,
// which the server copies byte for byte. In the PC's worker.log the line "the server has said nothing
// for 5s" tells the two apart.
//
// Owed at the next server sync, because pcctl is such a copy too: its comment at SessionDead ("a session
// ends within seconds of the ...") is old. SessionDead now stops the input; the session has SessionQuiet.

const (
	// SessionQuiet: how long the server may say nothing on the control connection of a session. The
	// server's own limit for the PC has the same name and value (ingest.SessionQuiet).
	SessionQuiet = 15 * time.Second
	// InputQuiet: ... and how long before input stops.
	InputQuiet = pcctl.SessionDead
	// InputFresh: the longest a message may have waited on the way for input to start again.
	InputFresh = 3 * time.Second
	// lineMemory: how far back the keep-alives are compared.
	lineMemory = 2 * time.Minute
)

// line follows what the server says in one session. The control reader feeds it, the input loop asks it.
type line struct {
	mu     sync.Mutex
	last   time.Time // the server's last word
	off    bool      // a silence reached InputQuiet and what arrives is not known to be fresh yet
	back   time.Time // when the line came back: the first word after the newest silence
	alives int       // keep-alives in this session
	count  uint64    // silences that reached InputQuiet
	// zeros: the smallest zero of the last lineMemory is the first one's. Both fields only grow from
	// one entry to the next, so a zero is kept only while it can still become the smallest.
	zeros []lineZero
}

// lineZero: a keep-alive that arrived at at says the server's count began at zero, or before.
type lineZero struct{ at, zero time.Time }

// begin: the session's start counts as keep-alive number 0.
func (l *line) begin(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last, l.alives, l.zeros = now, 0, nil
	l.countLocked(now)
}

func (l *line) countLocked(now time.Time) {
	z := lineZero{now, now.Add(-time.Duration(l.alives) * pcctl.SessionAlive)}
	n := len(l.zeros)
	for n > 0 && !l.zeros[n-1].zero.Before(z.zero) {
		n--
	}
	l.zeros = append(l.zeros[:n], z)
	for now.Sub(l.zeros[0].at) > lineMemory { // never the one just added
		l.zeros = l.zeros[1:]
	}
}

func (l *line) checkLocked(now time.Time) {
	if !l.off && !l.last.IsZero() && now.Sub(l.last) >= InputQuiet {
		l.off = true
		l.count++
	}
}

// heard: a message arrived. False = input in it is not applied: it may be from the silence.
func (l *line) heard(now time.Time, alive bool) (fresh bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(now) // the reader sees a silence even when the input loop has not looked yet
	if l.off && now.Sub(l.last) >= InputQuiet {
		l.back = now
	}
	l.last = now
	if alive {
		l.alives++
		l.countLocked(now)
	}
	if !l.off {
		return true
	}
	if len(l.zeros) == 0 {
		return false // a line that never began and never gave a keep-alive
	}
	sent := l.zeros[0].zero.Add(time.Duration(l.alives-2) * pcctl.SessionAlive) // at the earliest
	if !sent.Before(l.back) && now.Sub(sent) <= InputFresh {
		l.off = false
	}
	return !l.off
}

// proved: a renew grant just verified, over a nonce this PC gave out at that time. The grant, and all
// that follows it on the connection, was sent after that. Only a nonce given out once the line was back
// proves that nothing behind the grant is from the silence.
func (l *line) proved(nonce time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !nonce.Before(l.back) {
		l.off = false
	}
}

// silent: input is off. A line that never began (the input loop's own tests) is not silent.
func (l *line) silent(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(now)
	return l.off
}

// silences: how many there were, one going on now included. A request that waited while this number
// changed waited through a silence, also when that silence is already over.
func (l *line) silences(now time.Time) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked(now)
	return l.count
}
