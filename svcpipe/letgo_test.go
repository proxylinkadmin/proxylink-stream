// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

type noPlat struct{ Platform }

func (noPlat) SASPolicy() string { return "none" }

// letGoRig: a service's server and the raw other end of its pipe.
func letGoRig(t *testing.T, sup *Support) (s *Server, r io.Reader, w io.WriteCloser) {
	toW, fromS := io.Pipe()
	toS, fromW := io.Pipe()
	s = &Server{P: noPlat{}, Support: sup}
	go s.Serve(toS, fromS)
	t.Cleanup(func() { fromW.Close(); toW.Close() })
	for i := 0; ; i++ { // until it serves
		s.going.mu.Lock()
		on := s.going.w != nil
		s.going.mu.Unlock()
		if on {
			return s, toW, fromW
		}
		if i > 1000 {
			t.Fatal("it does not serve")
		}
		time.Sleep(time.Millisecond)
	}
}

// The worker's word counts only with the id of the question; without it the service goes on at its limit.
func TestLetGoTakesOnlyItsOwnAnswer(t *testing.T) {
	for _, right := range []bool{true, false} {
		s, r, w := letGoRig(t, &Support{})
		go func() {
			typ, p, err := ReadFrame(r, 64)
			if err != nil || typ != TLetGo || len(p) != 4 {
				t.Errorf("asked with %q %x: %v", typ, p, err)
				return
			}
			if !right {
				p = binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(p)+1)
			}
			_ = WriteFrame(w, TLetGo, p)
		}()
		t0 := time.Now()
		if got := s.LetGo(100 * time.Millisecond); got != right {
			t.Errorf("right id %v: %v", right, got)
		}
		if d := time.Since(t0); d > time.Second || !right && d < 100*time.Millisecond {
			t.Errorf("right id %v: after %s", right, d)
		}
	}
}

// A worker that reads nothing holds nobody up, and one that was never served is not waited for.
func TestLetGoIsBounded(t *testing.T) {
	s, _, _ := letGoRig(t, &Support{})
	t0 := time.Now()
	if s.LetGo(50*time.Millisecond) || time.Since(t0) > time.Second {
		t.Fatalf("after %s", time.Since(t0))
	}
	t0 = time.Now()
	if !(&Server{}).LetGo(time.Minute) || time.Since(t0) > time.Second {
		t.Fatal("a worker that was never served")
	}
}

// The question may come in the middle of a request of the worker's: both are answered.
func TestLetGoBesideARequest(t *testing.T) {
	s, r, w := letGoRig(t, &Support{})
	c := NewClient(r, w)
	let := make(chan struct{})
	c.OnLetGo(func() { <-let })
	yes := make(chan bool)
	go func() { yes <- s.LetGo(5 * time.Second) }()
	for i := 0; i < 20; i++ {
		if got := c.SASPolicy(); got != "none" {
			t.Fatalf("a request beside it: %q", got)
		}
	}
	close(let)
	if !<-yes {
		t.Fatal("not heard")
	}
}

// A managed PC has no such frame: its service refuses it and its worker ends on it, as on any frame it
// does not know.
func TestLetGoIsNothingOnAManagedPC(t *testing.T) {
	s, r, w := letGoRig(t, nil)
	go WriteFrame(w, TLetGo, []byte{0, 0, 0, 7})
	if typ, p, err := ReadFrame(r, 64); err != nil || typ != TAnswer || input.Result(p[4]) != input.BadBody {
		t.Fatalf("%q %x %v", typ, p, err)
	}
	c := NewClient(r, w)
	go s.going.write(TLetGo, []byte{0, 0, 0, 7})
	select {
	case <-c.dead:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker went on")
	}
}
