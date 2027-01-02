// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// What somebody copies ON this PC and is more than a short text. The question for it is a Files list
// and its bytes are a download: neither passes the applier, which is what knows the hold and the copy key. So the files
// worker asks the input loop, here, before the clipboard is read, before the answer leaves, and before the first byte of
// what was sealed (xfer.CopyAsk). A lock or a hold forgets the copy key, its proof and what was sealed before it, also when
// it is over again.

// copyRemembered: how long a proof is good for. The change itself was within copyProofAge of the key.
const copyRemembered = 10 * time.Second

// copyAskWait: the loop may stand in a wait inside the injector (about 5 s).
const copyAskWait = 8 * time.Second

type copyReq struct {
	s   *seat
	ask xfer.CopyAsk
	may chan xfer.CopyMay
}

// mayCopy: xfer.Worker.Copy. It is asked on the files worker's goroutines.
func (s *seat) mayCopy(q xfer.CopyAsk) xfer.CopyMay {
	r := copyReq{s, q, make(chan xfer.CopyMay, 1)}
	late := time.NewTimer(copyAskWait)
	defer late.Stop()
	select {
	case s.x.copyCh <- r:
	case <-s.ctx.Done():
		return xfer.CopyMay{R: xfer.SessionEnded}
	case <-late.C:
		return xfer.CopyMay{R: xfer.Busy}
	}
	select {
	case m := <-r.may:
		return m
	case <-s.ctx.Done():
		return xfer.CopyMay{R: xfer.SessionEnded}
	case <-late.C:
		return xfer.CopyMay{R: xfer.Busy}
	}
}

// forgetCopy: a lock, a sign-in screen, a permission prompt or a hold is on.
func (s *inSeat) forgetCopy() {
	s.mark, s.press, s.given, s.locks = copyMark{}, copyMark{}, 0, s.locks+1
}

// remember: m is of a press that went in just now (mayCopyPress). Ctrl with C, X or Insert and Shift with Delete are a copy or
// a cut by keys. A mouse button, Enter, Space, and C or X without Ctrl (the letter of a line in an open menu) go beside it.
// Insert and Delete alone are neither. A guest has only Ctrl with C or X: between that and the read they may press nothing
// (guestclip.go), and a click is exactly such a press.
func (s *inSeat) remember(ev input.Event, m copyMark) {
	if s.app.Guest() {
		if !isCopyKey(ev) {
			return
		}
		// a letter C is no copy, whatever their page says of it; and what somebody else has just copied in a slow program may
		// land after this key
		if s.mark = m; !s.app.HoldsCtrl() || s.app.OthersWithin(copyProofAge, m.at) {
			s.mark = copyMark{}
		}
		return
	}
	switch {
	case s.app.CopiesByKeys(ev):
		s.mark = m
	case ev.Kind == input.KindButton || ev.Scan != scanInsert && ev.Scan != scanDelete:
		s.press = m
	}
}

// markOf: the memory of the press with this number; the keys' when neither has it, which then proves nothing.
func (s *inSeat) markOf(key uint64) *copyMark {
	if key != 0 && s.press.seq == key {
		return &s.press
	}
	return &s.mark
}

// pressIsTheirs: nobody else pressed or let go of anything, sent a text or left since copyProofAge before this press. Foreign
// counts only what others copy by keys; a colleague's click on a Copy button, also in a slow program, must not come along.
func (s *inSeat) pressIsTheirs(now time.Time) bool {
	return !s.app.OthersWithin(now.Sub(s.press.at)+copyProofAge, now)
}

// proves: a get was answered. The number that was read while the clipboard was open is that of their copy, when it is the
// one that was seen changed, or when it is still so soon after their key that a change is theirs, and nobody copied through us.
func (s *inSeat) proves(d opDone, now time.Time) {
	m := s.markOf(d.copyKey)
	if d.copyKey == 0 || d.copyKey != m.seq || d.clip == 0 || d.clip == m.clip || d.flags&input.ClipChanged == 0 {
		return
	}
	if d.clip == d.seen || s.mayBeNewer(m, now) {
		m.proven, m.provenAt = d.clip, now
	}
}

// mayBeNewer: a change of the clipboard now is still taken for this person's copy.
func (s *inSeat) mayBeNewer(m *copyMark, now time.Time) bool {
	return m.newFor(now) > 0 && s.isTheirs(m, now)
}

func (m *copyMark) newFor(now time.Time) time.Duration {
	age := now.Sub(m.at)
	if m.at.IsZero() || age < 0 {
		return 0
	}
	return max(copyProofAge-age, 0)
}

// isTheirs: nobody else copied through us since this press; a click's own rule, and a guest's.
func (s *inSeat) isTheirs(m *copyMark, now time.Time) bool {
	return m.foreign == s.app.Foreign() && (m != &s.press || s.pressIsTheirs(now)) && (!s.app.Guest() || m.acts == s.actsNow())
}

// copyMay answers the files worker, on the input loop.
func (l *inLoop) copyMay(one *seat, q xfer.CopyAsk) xfer.CopyMay {
	var s *inSeat
	for _, o := range l.seats {
		if o.seat == one {
			s = o
		}
	}
	if s == nil || s.app.Stopped() || s.ctx.Err() != nil {
		return xfer.CopyMay{R: xfer.SessionEnded}
	}
	now := time.Now()
	l.look(now, func() { l.tick(now) }) // a lock of this moment counts
	s.app.TakeHoldChange()
	s.notes()
	l.state(s, false)
	l.watchSettle()
	if l.inj == nil || s.clipSeq == nil {
		return xfer.CopyMay{None: true}
	}
	switch {
	case s.app.DesktopName() != "Default":
		return xfer.CopyMay{R: xfer.Locked}
	case s.app.Holding(now):
		return xfer.CopyMay{R: xfer.WaitingForClick}
	}
	none := xfer.CopyMay{None: true, Locks: s.locks}
	if q.Step == xfer.CopyFetch {
		if q.Copy == 0 || q.Copy != s.given {
			return none
		}
		return xfer.CopyMay{}
	}
	if q.Step == xfer.CopyAnswer && q.Locks != s.locks {
		return none
	}
	m := s.markOf(q.Key)
	if q.Key == 0 {
		if s.app.Guest() {
			return none // the button gives a guest nothing
		}
	} else {
		if m.seq != q.Key || !s.isTheirs(m, now) {
			return none
		}
		if q.Step == xfer.CopyRead && (m.proven == 0 || now.Sub(m.provenAt) > copyRemembered) {
			changed, is := copyChanged(s.clipSeq, *m, q.Key, now)
			if !changed {
				return none
			}
			m.proven, m.provenAt = is, now
		}
		if q.Step == xfer.CopyAnswer && q.Clip != 0 {
			m.proven = q.Clip // read while it was open: the same, or a newer one within the time given for it
		}
	}
	if q.Step == xfer.CopyAnswer {
		s.given = q.Copy
		return xfer.CopyMay{}
	}
	may := xfer.CopyMay{Guest: s.app.Guest(), Any: q.Key == 0, Clip: m.proven, NewFor: m.newFor(now), Locks: s.locks}
	if may.Any {
		may.Clip, may.NewFor = 0, 0
	}
	return may
}
