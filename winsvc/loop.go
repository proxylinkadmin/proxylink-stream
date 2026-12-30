// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"fmt"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// exitQuickEnds: the service-specific exit code of a service that gave up (it then shows as stopped):
// workers that ended soon after their start, GiveUp in a row. A worker that cannot be STARTED
// never ends the service.
const exitQuickEnds = 3

// LeaveWait: what a worker gets to end by itself when the console went to another session: every held key
// and button let go, the session's end said to the server. Then it is ended, whatever it still does.
const LeaveWait = 2 * time.Second

// loopHost is Windows, or a test.
type loopHost interface {
	Console() uint32 // the session that has the console now, NoSession = none
	Start(sid uint32) (loopWorker, error)
}

// loopWorker is one running worker, alone in a job made for it.
type loopWorker interface {
	Session() uint32
	Pid() uint32
	Exited() (code uint32, exited bool)
	// Leave tells it that the console has gone to another session (svcpipe.TLeave). Never waits.
	Leave()
	// End ends it if it still runs, and closes its job, which ends whatever it started.
	End()
}

// serviceLoop is what the service decides at each look: one worker, in the console session, and which one
// ends or starts now. Pure but for its host, so a test drives it with any time.
type serviceLoop struct {
	h       loopHost
	logf    func(string, ...any)
	pol     *RestartPolicy // Backoff, and an end to it
	sess    *SessionPolicy // a flapping console session is not a restart loop
	board   *HealthBoard   // device signals: what the worker's pipe may read of pol
	w       loopWorker
	started time.Time
	leaving time.Time    // when w was told to leave; zero: it was not
	last    uint32       // the console session at the last look
	pastes  pasteSweeper // nil: none
}

// pasteSweeper is xfer.Sweeper: nothing of a paste stays on the PC.
type pasteSweeper interface {
	Look(now time.Time, console uint32)
	Finish(most time.Duration) bool
}

func newServiceLoop(h loopHost, board *HealthBoard, logf func(string, ...any)) *serviceLoop {
	return &serviceLoop{h: h, logf: logf, pol: NewRestartPolicy(), sess: NewSessionPolicy(), board: board, last: NoSession}
}

// step: one look. code other than 0: the service gives up and stops with it.
func (l *serviceLoop) step(now time.Time) (code uint32) {
	sid := l.h.Console()
	l.sess.Seen(now, sid)
	if l.pastes != nil && sid != NoSession {
		l.pastes.Look(now, sid)
	}
	if sid != l.last {
		l.last = sid
		l.pol.SessionChanged(now)
	}
	if l.w != nil {
		if !l.leaving.IsZero() {
			// Told to go: however it ends, it is no death and no quick end. Also when the console came
			// back meanwhile: its session with the server is over.
			if _, exited := l.w.Exited(); exited || now.Sub(l.leaving) >= LeaveWait {
				if !exited {
					l.logf("service: the worker did not leave within %s: ended", LeaveWait)
				}
				l.end()
			}
		} else if from := l.w.Session(); from != sid {
			// The console session changed: ended by us, not a death; the NEXT start is what
			// SessionPolicy bounds. No start waits for this end: Settle is longer than LeaveWait.
			if ok, line := l.sess.Ended(now, from, sid); ok {
				l.logf("%s", line)
			}
			l.leaving = now
			l.w.Leave()
		} else if exit, exited := l.w.Exited(); exited {
			// Exit code 3 (a hung session) is counted on the board, not as
			// one of the quick ends
			l.logf("%s", WorkerEnded(l.pol, l.board, now, now.Sub(l.started), exit))
			l.end()
			if l.pol.GaveUp() {
				return exitQuickEnds
			}
		}
	}
	if l.w != nil || sid == NoSession || !l.pol.MayStart(now) || !l.sess.MayStart(now, sid) {
		return 0
	}
	l.board.Publish(l.pol.Quick(), now, l.pol.Healthy) // before the worker exists: its first question finds it
	w, err := l.h.Start(sid)
	if err != nil {
		wait := l.pol.StartFailed(now)
		slow := ""
		if l.pol.StartsSlow() {
			slow = fmt.Sprintf("; %d or more in a row: slow now, but it never stops trying", l.pol.StartSlow)
		}
		l.logf("service: start the worker in session %d: %v (failed starts in a row: %d; again in %s%s)", sid, err, l.pol.failed, wait, slow)
		return 0
	}
	l.pol.Started()
	l.logf("service: worker pid %d in session %d", w.Pid(), sid)
	l.w, l.started = w, now
	return 0
}

// stop: the service ends, however it came to that: the worker, and then what was pasted in its sessions.
func (l *serviceLoop) stop() {
	l.end()
	if l.pastes != nil && !l.pastes.Finish(xfer.FinishWait) {
		l.logf("service: something pasted may still be on this PC; it is looked for again when the service starts")
	}
	l.pastes = nil
}

// end: the worker and everything in its job.
func (l *serviceLoop) end() {
	if l.w != nil {
		l.w.End()
		l.w, l.leaving = nil, time.Time{}
	}
}
