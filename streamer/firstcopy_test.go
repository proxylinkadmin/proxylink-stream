// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The first copy after somebody signed in: nobody has copied anything there yet, and Windows' number is still 0.
func TestTheFirstCopyAfterASignIn(t *testing.T) {
	r := newProofRig(t, true)
	r.clipSeq.Store(0)
	r.key(t, "ControlLeft", true)
	k := r.key(t, "KeyC", true)
	if a := r.get(t, k); !noText(a) || r.svc.count() != 0 {
		t.Fatalf("nothing copied: %+v, read %d times", a, r.svc.count())
	}
	r.clipSeq.Store(1)
	if a := r.get(t, k); a.Flags != input.ClipChanged || len(a.Units) == 0 {
		t.Fatalf("the first copy: %+v", a)
	}
}

func TestAZeroIsANumberOnlyBeforeThePress(t *testing.T) {
	at := time.Now()
	for _, c := range []struct {
		was, is uint32
		yes     bool
	}{{0, 0, false}, {0, 1, true}, {1, 0, false}, {5, 5, false}, {5, 6, true}} {
		if changed(func() uint32 { return c.is }, copyMark{seq: 5, clip: c.was, at: at}, 5, at) != c.yes {
			t.Errorf("from %d to %d: want %v", c.was, c.is, c.yes)
		}
	}
}
