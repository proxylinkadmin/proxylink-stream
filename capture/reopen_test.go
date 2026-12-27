// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"errors"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

func TestReopen(t *testing.T) {
	gone := errors.New("no display output")
	n, ending := 0, false
	try := func() error { n++; return gone }
	if err := reopen(func() bool { return ending }, try); !errors.Is(err, gone) || n != reopenTries {
		t.Fatalf("%v after %d tries", err, n)
	}
	n = 0
	if err := reopen(func() bool { return n == 2 }, try); !errors.Is(err, ErrEnding) || n != 2 {
		t.Fatalf("a session that ends in the second try: %v after %d", err, n)
	}
	n, ending = 0, true
	if err := reopen(func() bool { return ending }, try); !errors.Is(err, ErrEnding) || n != 0 {
		t.Fatalf("a session that has ended: %v after %d", err, n)
	}
	if err := reopen(func() bool { return false }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// A path given up because the session is ending is not left for the other one.
func TestAnEndingSessionGoesToNoOtherPath(t *testing.T) {
	p := newPC(t, "auto", func(*Stats) (*media.BGRA, error) { return nil, ErrEnding }, always(shade(9)))
	p.brokenAt = time.Now().Add(-time.Hour)
	if _, err := p.next(time.Millisecond, func() {}); !errors.Is(err, ErrEnding) || len(p.gds) != 0 {
		t.Fatalf("%v, gdi opened %d times", err, len(p.gds))
	}
}
