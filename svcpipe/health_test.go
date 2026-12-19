// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"errors"
	"io"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// Device signals: what the service answers to the worker's health question.
func TestHealthAnswer(t *testing.T) {
	f := newFx(t)
	if r, p := f.srv.Handle(THealth, nil); r != input.NotInThisBuild || p != nil {
		t.Fatalf("a service with no Health answered %s % x", r, p)
	}
	for _, c := range []struct {
		q, h, hung int
		res        input.Result
		body       []byte
	}{
		{0, 60, 0, input.Applied, []byte{0, 0, 60, 0}},
		{3, 60, 0, input.Applied, []byte{3, 0, 60, 0}},
		{255, 3600, 0, input.Applied, []byte{255, 0x0e, 0x10, 0}},
		{9000, 60, 0, input.Applied, []byte{255, 0, 60, 0}}, // capped: "that many or more"
		{-1, 0, 0, input.NotInThisBuild, nil},               // the board before any worker
		{0, 0, 0, input.NotInThisBuild, nil},
		{0, 3601, 0, input.NotInThisBuild, nil},
		{-5, 60, 0, input.NotInThisBuild, nil},
		// Workers in a row that hung in a session, beside the restart policy's count
		{0, 60, 2, input.Applied, []byte{0, 0, 60, 2}},
		{0, 60, 9000, input.Applied, []byte{0, 0, 60, 255}},
		{0, 60, -1, input.NotInThisBuild, nil},
	} {
		f.srv.Health = func() (int, int, int) { return c.q, c.h, c.hung }
		r, p := f.srv.Handle(THealth, nil)
		if r != c.res || string(p) != string(c.body) {
			t.Errorf("%d, %d: %s % x, want %s % x", c.q, c.h, r, p, c.res, c.body)
		}
	}
	if r, _ := f.srv.Handle(THealth, []byte{1}); r != input.BadBody {
		t.Fatalf("a question with a body: %s", r)
	}
}

// The worker's client against a real server over pipes: the answer, and every "cannot say" as an error.
func TestHealthClient(t *testing.T) {
	f := newFx(t)
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	go f.srv.Serve(r1, w2)
	c := NewClient(r2, w1)
	if _, _, _, err := c.Health(); !errors.Is(err, ErrNoHealth) {
		t.Fatalf("a service that cannot say: %v", err)
	}
	q, h, hung := 2, 60, 3
	f.srv.Health = func() (int, int, int) { return q, h, hung }
	if gq, gh, gn, err := c.Health(); err != nil || gq != 2 || gh != 60 || gn != 3 {
		t.Fatalf("%d %d %d %v", gq, gh, gn, err)
	}
	// The worker's word that a session proved reaches the service
	c.SessionProved() // a service with no Proved: refused, nothing breaks
	f.srv.Proved = func() { hung = 0 }
	c.SessionProved()
	if _, _, gn, err := c.Health(); err != nil || gn != 0 {
		t.Fatalf("after a proved session the service still says %d hung (%v)", gn, err)
	}
	q = -1
	if _, _, _, err := c.Health(); !errors.Is(err, ErrNoHealth) {
		t.Fatalf("a board that cannot say: %v", err)
	}
}

func TestProvedTakesNoBody(t *testing.T) {
	f := newFx(t)
	n := 0
	f.srv.Proved = func() { n++ }
	if r, _ := f.srv.Handle(TProved, []byte{1}); r != input.BadBody || n != 0 {
		t.Fatalf("a proved word with a body: %s, called %d", r, n)
	}
	if r, _ := f.srv.Handle(TProved, nil); r != input.Applied || n != 1 {
		t.Fatalf("%s, called %d", r, n)
	}
}
