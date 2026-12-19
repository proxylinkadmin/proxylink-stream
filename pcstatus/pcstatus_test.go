// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcstatus

import "testing"

func TestRoundTrip(t *testing.T) {
	for _, w := range []Word{{true, 0, 60}, {false, 3, 60}, {true, 255, 3600}, {false, 0, 1}} {
		got, ok := Parse(w.Marshal())
		if !ok || got != w {
			t.Errorf("%+v came back %+v %v", w, got, ok)
		}
	}
}

func TestAClosedShape(t *testing.T) {
	bad := [][]byte{nil, {}, {1}, {1, 0, 0}, {1, 0, 0, 60, 0}, {2, 0, 0, 60}, {0x81, 0, 0, 60}, {1, 0, 0, 0}, {1, 0, 0x0e, 0x11}, {1, 0, 0xff, 0xff}}
	for _, b := range bad {
		if _, ok := Parse(b); ok {
			t.Errorf("% x accepted", b)
		}
	}
}
