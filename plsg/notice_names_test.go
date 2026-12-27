// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package plsg

// The notice-word rule held against what the ProxyLink server really makes, not
// against its source text. notice-names.json is StreamNotice::named over names in many scripts
// (marks, digits of several scripts, cut at MAX, control and format characters); every name it
// makes must pass ValidNoticeWord and ride in a grant Parse accepts.

import (
	"bytes"
	"path/filepath"
	"testing"
)

type noticeNames struct {
	Max   int `json:"max"`
	Names []struct {
		Raw   string  `json:"raw"`
		Named *string `json:"named"`
	} `json:"names"`
}

func TestNoticeNamesFromPHPAccepted(t *testing.T) {
	var f noticeNames
	readJSON(t, filepath.Join("testdata", "notice-names.json"), &f)
	if f.Max != NoticeMax || len(f.Names) < 40 {
		t.Fatalf("fixture: max %d, %d names", f.Max, len(f.Names))
	}
	named := 0
	for _, n := range f.Names {
		if n.Named == nil {
			continue
		}
		named++
		w := *n.Named
		if !ValidNoticeWord(w, false) || !ValidNoticeWord(w, true) {
			t.Errorf("the server named %q as %q; the PC refuses it", n.Raw, w)
			continue
		}
		var nonce [32]byte
		msg := Message(Fields{Tunnel: 7, KeySHA: string(bytes.Repeat([]byte("a"), 64)), Session: "0b6c2f6e-3f7a-4c1e-9d2a-5b8e7c6d4a31",
			Link: 9, Rights: []string{"screen"}, Valid: 360, Nonce: nonce, Who: w, Team: w})
		if _, err := Parse(msg); err != nil {
			t.Errorf("a grant naming %q: %v", w, err)
		}
	}
	if named < 35 {
		t.Fatalf("only %d names", named)
	}
}
