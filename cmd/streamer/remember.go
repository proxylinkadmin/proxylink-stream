// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// What this PC remembers of H.264, for the choice of the next session's encoder (choose.go). It is one small file in
// the locked store. No picture is the one result that must not repeat, so the file says "begun" BEFORE H.264 is
// opened, and that goes when H.264 has given pictures for a minute or the session ends in good order: a worker that
// crashed or hung before that has said it too.

const (
	// costlyShare: H.264 for which this program took more than this of all the PC's processors while the screen
	// changed is not taken again. Measured on a VM with two processors: H.264 41 % in a scroll, VP8 15 %. VP8 keeps itself
	// under it, for it limits its own pictures (streamer/move.go).
	costlyShare = 0.25
	// costlyLeast: so many measurements of a second or more; more than half of them must be over the share.
	costlyLeast = 8
	// How long it holds. Then H.264 is tried once more; a failure that repeats holds twice as long each time.
	// The first time it is a day when nobody knows more than that the program ended (Windows may just have been shut
	// down), or when H.264 had given good pictures before the fault.
	unsureHold     = 24 * time.Hour
	failedHold     = 7 * 24 * time.Hour
	failedHoldMost = 56 * 24 * time.Hour
	costlyHold     = 30 * 24 * time.Hour
)

type h264Notes struct {
	Begun    time.Time `json:"begun"` // opened, and not proved yet; zero: not so
	Failed   time.Time `json:"failed"`
	Failures int       `json:"failures"`
	Unsure   bool      `json:"unsure,omitempty"` // one failure that says little: it holds for a day
	Why      string    `json:"why,omitempty"`
	Costly   time.Time `json:"costly"`
	Share    float64   `json:"share"` // of the PC, while the screen changed
}

// memory: the notes, and where they are kept. read and write nil: in this process only (a support session, which
// leaves nothing on the PC).
type memory struct {
	read  func() ([]byte, error)
	write func([]byte) error
	now   func() time.Time
	logf  func(string, ...any)

	mu sync.Mutex
	n  h264Notes
}

// load: a file that is not there or not ours says nothing. "Begun" that is still there: the worker ended with it.
func (m *memory) load() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.read == nil {
		return
	}
	b, err := m.read()
	if err != nil || json.Unmarshal(b, &m.n) != nil {
		m.n = h264Notes{}
		return
	}
	if !m.n.Begun.IsZero() {
		m.failed("the program ended before H.264 had given pictures for a minute", true)
	}
}

func (m *memory) save() {
	if m.write == nil {
		return
	}
	b, _ := json.Marshal(m.n)
	if err := m.write(append(b, '\n')); err != nil {
		m.logf("encoder: what this PC remembers of H.264 could not be written: %v", err)
	}
}

// hold: how long a failure counts.
func (n *h264Notes) hold() time.Duration {
	if n.Unsure {
		return unsureHold
	}
	h := failedHold
	for i := 1; i < n.Failures && h < failedHoldMost; i++ {
		h *= 2
	}
	return min(h, failedHoldMost)
}

// holds: it was less than hold ago. A clock that was put back does not make it hold for ever.
func (m *memory) holds(at time.Time, hold time.Duration) bool {
	return !at.IsZero() && m.now().Sub(at).Abs() < hold
}

// avoid: why the next session does not take H.264, "" when nothing speaks against it.
func (m *memory) avoid() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.n.hold(); m.holds(m.n.Failed, h) {
		return fmt.Sprintf("H.264 failed here (%s); VP8 until %s", m.n.Why, m.n.Failed.Add(h).UTC().Format("2006-01-02"))
	}
	if m.holds(m.n.Costly, costlyHold) {
		return fmt.Sprintf("H.264 took %.0f %% of this PC while the screen changed; VP8 until %s", 100*m.n.Share, m.n.Costly.Add(costlyHold).UTC().Format("2006-01-02"))
	}
	return ""
}

// begins: H.264 is about to be opened.
func (m *memory) begins() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n.Begun = m.now()
	m.save()
}

// notOpened: it did not open, and the other encoder is tried at once. Nothing to remember.
func (m *memory) notOpened() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n.Begun = time.Time{}
	m.save()
}

// failed: unsure as h264Notes.Unsure; it counts for the first failure only.
func (m *memory) failed(why string, unsure bool) {
	m.n.Begun, m.n.Failed, m.n.Why = time.Time{}, m.now(), why
	m.n.Unsure = unsure && m.n.Failures == 0
	m.n.Failures++
	m.save()
	m.logf("encoder: H.264 failed on this PC (%s): the next sessions take VP8, for %.0f days", why, m.n.hold().Hours()/24)
}

// used: what a session, or the readiness check, says of its encoder (streamer.Config.EncoderUsed).
func (m *memory) used(u streamer.EncoderUse) {
	if u.Codec != media.H264 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.Fault != "" {
		m.failed(u.Fault, u.Pictures > 0)
		return
	}
	was := m.n
	if u.Proved || u.Over {
		m.n.Begun = time.Time{}
	}
	if u.Over && u.Pictures > 0 { // a whole session without a fault
		m.n.Failed, m.n.Failures, m.n.Unsure, m.n.Why = time.Time{}, 0, false, ""
	}
	if n := len(u.Shares); n >= costlyLeast {
		over, sum := 0, 0.0
		for _, s := range u.Shares {
			if s > costlyShare {
				over, sum = over+1, sum+s
			}
		}
		if m.n.Costly, m.n.Share = (time.Time{}), 0; over*2 > n {
			m.n.Costly, m.n.Share = m.now(), sum/float64(over)
			m.logf("encoder: H.264 took %.0f %% of this PC while the screen changed: the next sessions take VP8, for %.0f days", 100*m.n.Share, costlyHold.Hours()/24)
		}
	}
	if m.n != was {
		m.save()
	}
}
