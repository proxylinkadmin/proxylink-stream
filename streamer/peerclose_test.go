// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestPeerClosed(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{io.EOF, true},
		{io.ErrUnexpectedEOF, true},
		{fmt.Errorf("read: %w", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}), true},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}, true},
		{os.ErrDeadlineExceeded, false},
		{net.ErrClosed, false},
		{context.Canceled, false},
		{errors.New("frame: does not authenticate"), false},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}, false},
	} {
		if got := peerClosed(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}

// On a real socket: the peer closing is seen as such; a read deadline (the peer went silent) is not.
func TestPeerClosedOnARealSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, closeIt := range []bool{true, false} {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if closeIt {
			s.Close()
		}
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = io.ReadFull(c, make([]byte, 2))
		if peerClosed(err) != closeIt {
			t.Errorf("peer closed %v: %v read as %v", closeIt, err, peerClosed(err))
		}
		c.Close()
		s.Close()
	}
}
