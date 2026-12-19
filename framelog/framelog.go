// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package framelog writes one line per event of a frame's life (the
// delay-tail instrument): capture, encode, send, relay arrival, relay forward.
// Times are wall-clock microseconds (Unix) of the machine that writes them, so
// the PC's lines are joined with the server's through a measured clock
// offset. A nil *Log writes nothing: the product never carries one.
package framelog

import (
	"bufio"
	"fmt"
	"io"
	"sync"
	"time"
)

type Log struct {
	mu   sync.Mutex
	w    *bufio.Writer
	c    io.Closer
	stop chan struct{}
}

// New starts a log over w; it is flushed every 500 ms and on Close.
func New(w io.WriteCloser) *Log {
	l := &Log{w: bufio.NewWriterSize(w, 1<<16), c: w, stop: make(chan struct{})}
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				l.mu.Lock()
				_ = l.w.Flush()
				l.mu.Unlock()
			case <-l.stop:
				return
			}
		}
	}()
	return l
}

// Us is a time as Unix microseconds.
func Us(t time.Time) int64 { return t.UnixMicro() }

// Line writes kind followed by the values, space separated.
func (l *Log) Line(kind string, v ...any) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.WriteString(kind)
	for _, x := range v {
		_, _ = fmt.Fprintf(l.w, " %v", x)
	}
	_ = l.w.WriteByte('\n')
}

func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	close(l.stop)
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.w.Flush()
	return l.c.Close()
}
