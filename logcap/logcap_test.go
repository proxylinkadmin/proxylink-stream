// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package logcap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// worker.log is never larger than the cap, whatever is written.
func TestTheFileNeverPassesTheCap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "worker.log")
	c, err := Open(p, 4096)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 99) + "\n")
	for i := 0; i < 1000; i++ { // 100 kB written
		if _, err := c.Write(line); err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(p); st.Size() > 4096 {
			t.Fatalf("file %d bytes after %d writes", st.Size(), i+1)
		}
	}
	c.Close()
	b, _ := os.ReadFile(p)
	if !bytes.Contains(b, []byte("log cut at 4096 bytes")) || !bytes.HasSuffix(b, line) {
		t.Fatalf("after the cut: %q...", b[:80])
	}
}

// A file already over the cap (left by an older build) is cut when opened.
func TestAnOversizedFileIsCutOnOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(p, bytes.Repeat([]byte("y"), 10000), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Open(p, 4096)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if st, _ := os.Stat(p); st.Size() > 200 {
		t.Fatalf("not cut: %d bytes", st.Size())
	}
}

func TestOneHugeWriteIsShortened(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.log")
	c, _ := Open(p, 1024)
	if n, err := c.Write(bytes.Repeat([]byte("z"), 5000)); err != nil || n != 5000 {
		t.Fatalf("n %d err %v", n, err)
	}
	c.Close()
	if st, _ := os.Stat(p); st.Size() > 1024 {
		t.Fatalf("%d bytes", st.Size())
	}
}

// Opening again writes after what is there (a restarted worker keeps the
// lines of the one before, up to the cap).
func TestReopenAppends(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.log")
	for _, s := range []string{"one\n", "two\n"} {
		c, err := Open(p, 1024)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(s))
		c.Close()
	}
	if b, _ := os.ReadFile(p); string(b) != "one\ntwo\n" {
		t.Fatalf("%q", b)
	}
}
