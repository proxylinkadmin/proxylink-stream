// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// Device signals (packages pcstatus and pcready): the worker
// asks the SERVICE, which owns the restart policy, how many quick ends in a row it counts now and
// what its healthy mark is, and says both to ingest in its keep-alive's status word. The count
// lives in the service's memory only (winsvc.RestartPolicy); the worker has none of its own.
//
//	worker -> service   'H' id(4)
//	service -> worker   'a' id(4) | result(1) | quick(1) | healthy seconds(2, big endian) | hung(1)
//
// quick is capped at 255 ("that many or more"). A service with no Health, a count below 0 or a
// mark outside 1..3600 answers NotInThisBuild with no body: the worker then knows nothing and is
// not ready (unknown is never healthy).
//
// hung: how many workers in a row the service saw end with ExitHung, the
// session watchdog's exit code (a capture or encoder call that never returned), with no session
// proved since. It is NOT one of the restart policy's quick ends: such a worker usually lived long past the
// healthy mark, so the restart policy counts nothing and the next worker would know nothing. The new worker's
// tracker starts its capture hold from this count (pcready). Capped at 255, in the service's
// memory only, set back to 0 by the worker's word that a session sent frames and ended clean:
//
//	worker -> service   'V' id(4)
//	service -> worker   'a' id(4) | result(1)

const healthLen = 4

// ExitHung: the worker's exit code when ONE capture or encoder call of a session that was told to
// end did not return within the watchdog's limit (streamer.Config.OnHung's default). The service
// counts it (winsvc.WorkerEnded).
const ExitHung = 3

// ExitStuck: ... when a session did not end within the watchdog's longest limit and no such call was
// hung (streamer.Config.OnStuck's default). An ordinary end to the service: not counted as a hang.
const ExitStuck = 4

// MaxHealthy is pcstatus.MaxHealthy (a test holds them equal; svcpipe does not import the word).
const MaxHealthy = 3600

func (s *Server) health(p []byte) (input.Result, []byte) {
	if len(p) != 0 {
		return input.BadBody, nil
	}
	if s.Health == nil {
		return input.NotInThisBuild, nil
	}
	q, h, hung := s.Health()
	if q < 0 || h < 1 || h > MaxHealthy || hung < 0 {
		return input.NotInThisBuild, nil
	}
	if q > 255 {
		q = 255
	}
	if hung > 255 {
		hung = 255
	}
	return input.Applied, append(binary.BigEndian.AppendUint16([]byte{byte(q)}, uint16(h)), byte(hung))
}

// proved: the worker says a session sent frames and ended with no capture or encoder error.
func (s *Server) proved(p []byte) (input.Result, []byte) {
	if len(p) != 0 {
		return input.BadBody, nil
	}
	if s.Proved == nil {
		return input.NotInThisBuild, nil
	}
	s.Proved()
	return input.Applied, nil
}

var ErrNoHealth = errors.New("svcpipe: the service did not say its health")

// Health: the service's answer, or an error for anything else (no answer within the pipe's wait, a
// service that cannot say, a malformed body). The caller treats an error as "not known".
func (c *Client) Health() (quick uint8, healthy uint16, hung uint8, err error) {
	r, p := c.ask(THealth, nil)
	if r != input.Applied {
		return 0, 0, 0, fmt.Errorf("%w (%s)", ErrNoHealth, r)
	}
	if len(p) != healthLen {
		return 0, 0, 0, fmt.Errorf("%w (%d bytes)", ErrNoHealth, len(p))
	}
	healthy = binary.BigEndian.Uint16(p[1:3])
	if healthy < 1 || healthy > MaxHealthy {
		return 0, 0, 0, fmt.Errorf("%w (a healthy mark of %d s)", ErrNoHealth, healthy)
	}
	return p[0], healthy, p[3], nil
}

// SessionProved: tell the service a session sent frames and ended clean (it forgets its count of
// hung workers). The answer is not needed: a service that did not hear it keeps the count, which
// only holds the NEXT worker's `ready` off for longer.
func (c *Client) SessionProved() { c.ask(TProved, nil) }
