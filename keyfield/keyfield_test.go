// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package keyfield

import (
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/input"
)

// What the PC sends must read back as what it meant, for every result and release reason.
func TestMarkSplitRoundTrip(t *testing.T) {
	for r := 0; r < 0x40; r++ {
		for _, f := range []Field{NotKnown, Clear, Secret} {
			a, got := Split(input.Ack{Result: Mark(input.Result(r), f)})
			if got != f || a.Result != input.Result(r) {
				t.Fatalf("result %d field %v: split %v %v", r, f, a.Result, got)
			}
		}
	}
}
