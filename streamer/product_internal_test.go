// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"bytes"
	"testing"
)

// The session's input key is zeroed when the session ended (serve calls
// forgetKeys right after run returns).
func TestForgetKeysZeroesTheInputKey(t *testing.T) {
	k := bytes.Repeat([]byte{7}, 32)
	x := &sess{key: k}
	x.forgetKeys()
	if !bytes.Equal(k, make([]byte, 32)) {
		t.Fatalf("key after the session: %x", k)
	}
	(&sess{}).forgetKeys() // no key: nothing to do
}
