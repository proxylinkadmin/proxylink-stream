// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package framelog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAppendKeepsWhatAnEarlierWorkerWrote(t *testing.T) {
	p := filepath.Join(t.TempDir(), "frames.log")
	for i, kind := range []string{"F", "P"} {
		f, rot, err := OpenAppend(p, MaxFile)
		if err != nil || rot {
			t.Fatal(err, rot)
		}
		l := New(f)
		l.Line("S", int64(i), "start", 1)
		l.Line(kind, 1, 2)
		// worker 0 "crashes": no Close, but the ticker flushes; then Close
		l.Close()
	}
	b, _ := os.ReadFile(p)
	if got := string(b); got != "S 0 start 1\nF 1 2\nS 1 start 1\nP 1 2\n" {
		t.Fatalf("%q", got)
	}
}

func TestOpenAppendRotatesPastTheCap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "frames.log")
	os.WriteFile(p, []byte(strings.Repeat("x", 100)), 0o644)
	os.WriteFile(filepath.Join(dir, "frames.old.log"), []byte("older"), 0o644)
	f, rot, err := OpenAppend(p, 50)
	if err != nil || !rot {
		t.Fatal(err, rot)
	}
	f.WriteString("new\n")
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(dir, "frames.old.log")); len(b) != 100 {
		t.Fatalf("old: %d bytes", len(b))
	}
	if b, _ := os.ReadFile(p); string(b) != "new\n" {
		t.Fatalf("new: %q", b)
	}
}
