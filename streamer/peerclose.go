// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
)

// firstErrConn keeps the first error a connection's Read or Write returned (the handshake's:
// pcctl reports a failed handshake in words, not as the error it met).
type firstErrConn struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *firstErrConn) note(err error) {
	if err != nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
}

func (c *firstErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.note(err)
	return n, err
}

func (c *firstErrConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.note(err)
	return n, err
}

func (c *firstErrConn) first() error { c.mu.Lock(); defer c.mu.Unlock(); return c.err }

// peerClosed: did the control connection end because the PEER closed it? True for an end of
// stream (the server closed: a protocol error it found, a newer connection of the same device,
// its own shutdown) and for a reset. False for everything else: a read deadline (the server went
// silent), our own close, a frame that did not authenticate, a write that timed out. Used only to
// tell "the server ended it" from "lost" (backoff.go, early closes); when in doubt it is "lost",
// which keeps the quick schedule.
func peerClosed(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	for _, e := range peerErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
