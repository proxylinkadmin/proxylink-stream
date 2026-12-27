// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// TLeave comes unasked, also between a question and its answer: it closes Leave and disturbs nothing.
func TestLeaveIsHeardAndTheAnswersGoOn(t *testing.T) {
	fromSvc, toWorker := io.Pipe()
	fromWorker, toSvc := io.Pipe()
	defer toWorker.Close()
	defer toSvc.Close()
	c := NewClient(fromSvc, toSvc)
	select {
	case <-c.Leave():
		t.Fatal("told to leave by nobody")
	default:
	}
	go func() {
		_, p, err := ReadFrame(fromWorker, MaxPayload)
		if err != nil {
			return
		}
		_ = WriteFrame(toWorker, TLeave, nil)
		_ = WriteFrame(toWorker, TLeave, nil) // twice is not a crash
		_ = WriteFrame(toWorker, TAnswer, append(append([]byte{}, p[:4]...), byte(input.Applied), 'o', 'k'))
	}()
	if got := c.SASPolicy(); got != "ok" {
		t.Fatalf("the answer after TLeave: %q", got)
	}
	select {
	case <-c.Leave():
	case <-time.After(time.Second):
		t.Fatal("not told")
	}
}

// One with a payload is no TLeave: the client ends, as for every frame it does not know.
func TestALeaveWithAPayloadEndsTheClient(t *testing.T) {
	fromSvc, toWorker := io.Pipe()
	c := NewClient(fromSvc, io.Discard)
	go func() { _ = WriteFrame(toWorker, TLeave, []byte{1}) }()
	select {
	case <-c.dead:
	case <-c.Leave():
		t.Fatal("taken as a leave")
	case <-time.After(2 * time.Second):
		t.Fatal("the client went on")
	}
}
