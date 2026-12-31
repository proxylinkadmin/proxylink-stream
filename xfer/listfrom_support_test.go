// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"encoding/json"
	"fmt"
	"testing"
)

// The rest of a large folder: the same entries, in the same order, each of them once.
func TestALargeFolderIsListedToItsEnd(t *testing.T) {
	const all = 2*MaxEntries + 345
	fs := newRig(t).fs
	fs.Mkdir(dl + `\big`)
	for i := 0; i < all; i++ {
		fs.Put(fmt.Sprintf(`%s\big\file %05d.txt`, dl, i), []byte("x"))
	}
	h := &helperState{fs: fs}
	seen, word, asked := map[string]bool{}, KnownDownloads+`\big`, 0
	for folder := word; ; asked++ {
		if CheckListFolder(folder) != "" {
			t.Fatalf("%q is refused", folder)
		}
		r, b := h.list(folder)
		var got struct {
			E    []struct{ N string } `json:"e"`
			More int                  `json:"more"`
		}
		if r != OK || json.Unmarshal(b[listHead:], &got) != nil || len(got.E) == 0 && got.More > 0 {
			t.Fatalf("%s: %v", folder, r)
		}
		for _, e := range got.E {
			if e.N == "" || seen[e.N] {
				t.Fatalf("%q came twice", e.N)
			}
			seen[e.N] = true
		}
		if len(seen)+got.More != all {
			t.Fatalf("%d seen and %d more, of %d", len(seen), got.More, all)
		}
		if got.More == 0 {
			break
		}
		folder = fmt.Sprintf(`%s\%d\%s`, KnownFrom, len(seen), word)
	}
	if asked != 2 {
		t.Errorf("asked %d times for the rest", asked)
	}
	if r, b := h.list(KnownFrom + `\9000\` + word); r != OK || string(b[listHead:listHead+7]) != `{"e":[]` {
		t.Errorf("past the end: %v %s", r, b[listHead:])
	}
}

func TestTheWordForTheRestOfAFolder(t *testing.T) {
	for f, want := range map[string]struct {
		folder string
		from   int
	}{
		`known:from\2000\C:\big`: {`C:\big`, 2000}, `known:from\1\D:\`: {`D:\`, 1}, `known:from\2000\known:downloads\a`: {`known:downloads\a`, 2000},
	} {
		if folder, from := listFrom(f); folder != want.folder || from != want.from || CheckListFolder(f) != "" {
			t.Errorf("%q: %q %d", f, folder, from)
		}
		if CheckFolder(f) == "" || CheckUploadFolder(f) == "" || IsKnownFolder(f) {
			t.Errorf("%q is taken as a folder", f)
		}
	}
	for _, f := range []string{`known:from\0\C:\a`, `known:from\-1\C:\a`, `known:from\02\C:\a`, `known:from\+2\C:\a`, `known:from\1000001\C:\a`,
		`known:from\5`, `known:from\5\`, `known:from\5\\\\host\share`, `known:from\5\known:drives`, `known:from\5\known:from\5\C:\a`, `known:from\5\C:\a\..\b`, `known:from`} {
		if CheckListFolder(f) == "" {
			t.Errorf("%q is taken", f)
		}
	}
}
