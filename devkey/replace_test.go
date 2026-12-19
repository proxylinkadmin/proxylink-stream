// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package devkey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The session state is replaced atomically. A reader running all the time
// never finds the file missing or empty (WritePublic removed it first), and a failed replace
// leaves the old word and no temporary file, and SAYS it failed.
func TestReplacePublicNeverMissing(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	if err := st.ReplacePublic(FileSession, []byte("none\n")); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var bad atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			b, err := st.Read(FileSession)
			if err != nil || (string(b) != "none\n" && string(b) != "running\n") {
				bad.Add(1)
			}
		}
	}()
	for i := 0; i < 3000; i++ {
		w := "none\n"
		if i%2 == 0 {
			w = "running\n"
		}
		if err := st.ReplacePublic(FileSession, []byte(w)); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	<-done
	if n := bad.Load(); n != 0 {
		t.Fatalf("a reader found the state missing or torn %d times", n)
	}
	ents, _ := os.ReadDir(st.Dir)
	if len(ents) != 1 {
		t.Fatalf("files left: %v", ents)
	}
}

func TestReplacePublicFailureKeepsOldAndSaysSo(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	if err := st.ReplacePublic(FileSession, []byte("none\n")); err != nil {
		t.Fatal(err)
	}
	old := replaceHook
	t.Cleanup(func() { replaceHook = old })
	replaceHook = func(string, string) error { return errors.New("sharing violation") }
	if err := st.ReplacePublic(FileSession, []byte("running\n")); err == nil {
		t.Fatal("a failed replace said nothing")
	}
	if b, _ := os.ReadFile(filepath.Join(st.Dir, FileSession)); string(b) != "none\n" {
		t.Fatalf("state %q", b)
	}
	ents, _ := os.ReadDir(st.Dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".new-") {
			t.Fatalf("temporary left: %s", e.Name())
		}
	}
}
