// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeProbe struct {
	pid   int
	code  int
	hang  bool
	mu    sync.Mutex
	kill  chan struct{}
	once  sync.Once
	stdin closeRec
}

type closeRec struct{ closed bool }

func (c *closeRec) Write(p []byte) (int, error) { return len(p), nil }
func (c *closeRec) Close() error                { c.closed = true; return nil }

func (f *fakeProbe) Pid() int              { return f.pid }
func (f *fakeProbe) Stdin() io.WriteCloser { return &f.stdin }
func (f *fakeProbe) Stdout() io.Reader     { return bytes.NewReader(nil) }
func (f *fakeProbe) Kill()                 { f.once.Do(func() { close(f.kill) }) }
func (f *fakeProbe) Wait() (int, error) {
	if f.hang {
		<-f.kill
		return 1, nil
	}
	return f.code, nil
}

func TestRunProbesVerdicts(t *testing.T) {
	codes := map[Launch]int{{Level: TokenLow, Detached: false}: ProbeHardware, {Level: TokenLowDesk, Detached: false}: ProbeHardware, {Level: TokenLowWR, Detached: false}: ProbeNoHW, {Level: TokenLowDeny, Detached: false}: int(int32(-1073741502)),
		{Level: TokenLowDeny, Detached: true}: int(int32(-1073741502)), {Level: TokenLowDenyDesk, Detached: false}: ProbeStepFail, {Level: TokenLowDenyDesk, Detached: true}: ProbeHardware,
		{Level: TokenLowDenyDesk, Detached: true, HandlesOnly: true}: int(int32(-1073741502))}
	var logged []string
	n := 0
	spawnFor := func(l Launch) Spawn {
		n++
		pid := 100 + n
		return func() (Proc, error) { return &fakeProbe{pid: pid, code: codes[l], kill: make(chan struct{})}, nil }
	}
	v := RunProbes(AllProbes, spawnFor, func(f string, a ...any) { logged = append(logged, f) }, time.Second)
	if len(v) != 8 || len(logged) != 8 {
		t.Fatalf("verdicts %d logged %d", len(v), len(logged))
	}
	want := []string{"probe low (pid 101): PASS", "probe low-desk (pid 102): PASS", "probe low-wr (pid 103): STARTS, NO HARDWARE", "probe low-deny (pid 104): DIES BEFORE MAIN",
		"probe low-deny+detached (pid 105): DIES BEFORE MAIN", "probe low-deny-desk (pid 106): a step", "probe low-deny-desk+detached (pid 107): PASS",
		"probe low-deny-desk+handles+detached (pid 108): DIES BEFORE MAIN with the desktop NOT named"}
	for i, w := range want {
		if !strings.HasPrefix(v[i], w) {
			t.Fatalf("verdict %d = %q, want prefix %q", i, v[i], w)
		}
	}
	if !strings.Contains(v[3], "STATUS_DLL_INIT_FAILED") || strings.Contains(v[3], "UNDECIDED") {
		t.Fatalf("0xC0000142 not said in words: %q", v[3])
	}
}

// A 0xC0000142 at a private-desktop level is UNDECIDED, never
// "not the desktop"; at a level without one it is said as before.
func TestProbeDllInitOnPrivateDesktopIsUndecided(t *testing.T) {
	code := int(int32(-1073741502))
	for _, l := range []Launch{{Level: TokenLowDenyDesk, Detached: false}, {Level: TokenLowDenyDesk, Detached: true}, {Level: TokenLowDesk, Detached: false}} {
		v := ProbeVerdict(l, code, nil, false)
		if !strings.Contains(v, "DIES BEFORE MAIN, UNDECIDED") || !strings.Contains(v, "does not decide the cause") {
			t.Fatalf("%s: %q", l, v)
		}
		if strings.Contains(v, "not the desktop:") {
			t.Fatalf("%s overclaims: %q", l, v)
		}
	}
	for _, l := range []Launch{{Level: TokenLowDeny, Detached: false}, {Level: TokenLow, Detached: false}} {
		if v := ProbeVerdict(l, code, nil, false); strings.Contains(v, "UNDECIDED") {
			t.Fatalf("%s: %q", l, v)
		}
	}
}

func TestProbeHangIsKilledAndStartErrorSaid(t *testing.T) {
	f := &fakeProbe{pid: 7, hang: true, kill: make(chan struct{})}
	v := RunProbes([]Launch{{Level: TokenLowDenyDesk, Detached: false}}, func(Launch) Spawn { return func() (Proc, error) { return f, nil } }, func(string, ...any) {}, 50*time.Millisecond)
	if !strings.Contains(v[0], "no answer") || !strings.Contains(v[0], "killed") {
		t.Fatalf("hang: %q", v[0])
	}
	if !f.stdin.closed {
		t.Fatal("the probe's stdin was not closed")
	}
	v = RunProbes([]Launch{{Level: TokenLowDenyDesk, Detached: false}}, func(Launch) Spawn { return func() (Proc, error) { return nil, errors.New("private desktop: x") } }, func(string, ...any) {}, time.Second)
	if !strings.Contains(v[0], "did not start: private desktop: x") {
		t.Fatalf("start error: %q", v[0])
	}
}

func TestParseProbeLevels(t *testing.T) {
	for _, s := range []string{"", "0"} {
		if l, err := ParseProbeLevels(s); err != nil || l != nil {
			t.Fatalf("%q: %v %v", s, l, err)
		}
	}
	if l, _ := ParseProbeLevels("all"); len(l) != 8 || l[7] != (Launch{Level: TokenLowDenyDesk, Detached: true, HandlesOnly: true}) || l[0] != (Launch{Level: TokenLow, Detached: false}) || l[1] != (Launch{Level: TokenLowDesk, Detached: false}) {
		t.Fatalf("all: %v", l)
	}
	if l, err := ParseProbeLevels("low-desk"); err != nil || len(l) != 1 || l[0] != (Launch{Level: TokenLowDesk, Detached: false}) {
		t.Fatalf("low-desk: %v %v", l, err)
	}
	if l, err := ParseProbeLevels("low-deny+detached,low-deny-desk"); err != nil || len(l) != 2 || l[0] != (Launch{Level: TokenLowDeny, Detached: true}) || l[1] != (Launch{Level: TokenLowDenyDesk, Detached: false}) {
		t.Fatalf("list: %v %v", l, err)
	}
	if l, err := ParseProbeLevels("low-deny-desk+handles+detached,low-desk+handles"); err != nil || len(l) != 2 ||
		l[0] != (Launch{Level: TokenLowDenyDesk, Detached: true, HandlesOnly: true}) || l[1] != (Launch{Level: TokenLowDesk, HandlesOnly: true}) {
		t.Fatalf("handles: %v %v", l, err)
	}
	if l, _ := ParseProbeLevels("low-deny-desk+handles+detached"); l[0].String() != "low-deny-desk+handles+detached" {
		t.Fatalf("handles words: %q", l[0].String())
	}
	for _, s := range []string{"low,", "system", "low,,low", "+detached", "low+Detached", "low+handles", "low-deny+handles", "low-deny-desk+detached+handles", "+handles"} {
		if _, err := ParseProbeLevels(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestParseConsoleAndLaunchWords(t *testing.T) {
	for in, want := range map[string]bool{"": false, "nowindow": false, "detached": true} {
		if got, err := ParseConsole(in); err != nil || got != want {
			t.Fatalf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseConsole("none"); err == nil {
		t.Fatal("none accepted")
	}
	if (Launch{Level: TokenLowDenyDesk, Detached: true}).String() != "low-deny-desk+detached" || (Launch{}).String() != "low" {
		t.Fatal("launch words")
	}
}

// Exit 2 is said as Go's runtime throw with what its "not found" means.
func TestProbeVerdictGoRuntimeThrow(t *testing.T) {
	v := ProbeVerdict(Launch{Level: TokenLowDeny, Detached: true}, 2, nil, false)
	if !strings.Contains(v, "Go's runtime before main") || !strings.Contains(v, "not a missing file") {
		t.Fatalf("%q", v)
	}
}

// +handles sets lpDesktop to "", and an EMPTY string does
// not mean "the inherited handles": Windows may connect the child to another
// station and desktop by its own rules. So a PASS there is not "B on our
// private desktop" unless the child's own steps 3 and 4 say so.
func TestAHandlesPassDoesNotClaimThePrivateDesktop(t *testing.T) {
	v := ProbeVerdict(Launch{Level: TokenLowDenyDesk, Detached: true, HandlesOnly: true}, ProbeHardware, nil, false)
	if !strings.Contains(v, "NOT PROVEN") || !strings.Contains(v, "WinSta0") || !strings.Contains(v, "plenc-") {
		t.Fatalf("a +handles PASS must not claim the private desktop: %q", v)
	}
	if v := ProbeVerdict(Launch{Level: TokenLowDesk}, ProbeHardware, nil, false); strings.Contains(v, "NOT PROVEN") {
		t.Fatalf("a named private desktop PASS: %q", v)
	}
}
