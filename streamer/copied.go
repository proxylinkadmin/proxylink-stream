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
func (s *inSeat) forgetCopy() { s.mark, s.given, s.locks = copyMark{}, 0, s.locks+1 }

// proves: a get was answered. The number that was read while the clipboard was open is that of their copy, when it is the
// one that was seen changed, or when it is still so soon after their key that a change is theirs, and nobody copied through us.
func (s *inSeat) proves(d opDone, now time.Time) {
	m := &s.mark
	if d.copyKey == 0 || d.copyKey != m.seq || d.clip == 0 || d.clip == m.clip || d.flags&input.ClipChanged == 0 {
		return
	}
	if d.clip == d.seen || s.mayBeNewer(now) {
		m.proven, m.provenAt = d.clip, now
	}
}

// mayBeNewer: a change of the clipboard now is still taken for this person's copy.
func (s *inSeat) mayBeNewer(now time.Time) bool { return s.newFor(now) > 0 && s.isTheirs() }

func (s *inSeat) newFor(now time.Time) time.Duration {
	age := now.Sub(s.mark.at)
	if s.mark.at.IsZero() || age < 0 {
		return 0
	}
	return max(copyProofAge-age, 0)
}

// isTheirs: nobody else copied through us since the copy key; and a guest's own rule.
func (s *inSeat) isTheirs() bool {
	return s.mark.foreign == s.app.Foreign() && (!s.app.Guest() || s.mark.acts == s.actsNow())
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
	if q.Key == 0 {
		if s.app.Guest() {
			return none // the button gives a guest nothing
		}
	} else {
		m := &s.mark
		if m.seq != q.Key || m.clip == 0 || !s.isTheirs() {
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
	may := xfer.CopyMay{Guest: s.app.Guest(), Any: q.Key == 0, Clip: s.mark.proven, NewFor: s.newFor(now), Locks: s.locks}
	if may.Any {
		may.Clip, may.NewFor = 0, 0
	}
	return may
}
