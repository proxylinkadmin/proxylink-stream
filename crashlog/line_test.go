// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package crashlog

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

var at = time.Date(2026, 12, 18, 13, 13, 59, 123456000, time.UTC)

func TestAccessViolationInAModule(t *testing.T) {
	f := Fault{Code: 0xC0000005, NParams: 2, Info0: 0, Info1: 0x10, PC: 0x7ffa12345678, ModBase: 0x7ffa12300000,
		InModule: true, Module: []byte("nvEncMFTH264x.dll"), Thread: 4242}
	got := string(AppendLine(nil, at, f))
	want := "2026/12/18 13:13:59.123456 UTC CRASH: native exception 0xc0000005 (access violation, read of 0x10) at 0x7ffa12345678 in nvEncMFTH264x.dll+0x45678, thread 4242, flags 0x0; Windows ends the worker with this code now\n"
	if got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

func TestExecuteInNoModuleSaysSo(t *testing.T) {
	f := Fault{Code: 0xC0000005, NParams: 2, Info0: 8, Info1: 0x7ffa00001000, PC: 0x7ffa00001000}
	got := string(AppendLine(nil, at, f))
	for _, w := range []string{"execute at 0x7ffa00001000", "in no loaded module (an unloaded DLL"} {
		if !strings.Contains(got, w) {
			t.Fatalf("%q lacks %q", got, w)
		}
	}
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatal("one line")
	}
}

func TestOtherCodes(t *testing.T) {
	for code, w := range map[uint32]string{0xC0000094: "divide by zero", 0xC00000FD: "stack overflow", 0xE06D7363: "0xe06d7363 at"} {
		if got := string(AppendLine(nil, at, Fault{Code: code})); !strings.Contains(got, w) {
			t.Fatalf("%x: %q", code, got)
		}
	}
}

// The filter runs on a thread that has just faulted: nothing may allocate.
func TestNoAllocation(t *testing.T) {
	buf := make([]byte, 0, LineBufSize)
	mod := make([]byte, 0, 260)
	path := utf16.Encode([]rune(`C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_0123456789abcdef\nvEncMFTH264x.dll`))
	n := testing.AllocsPerRun(200, func() {
		m := BaseName(mod[:0], path)
		_ = AppendLine(buf[:0], at, Fault{Code: 0xC0000005, NParams: 2, Info0: 1, Info1: ^uintptr(0), PC: ^uintptr(0), ModBase: 1, InModule: true, Module: m, Thread: 1 << 31, Flags: 1})
	})
	if n != 0 {
		t.Fatalf("%v allocations", n)
	}
	// The longest line fits the buffer the filter keeps.
	long := make([]byte, 260)
	for i := range long {
		long[i] = 'x'
	}
	l := AppendLine(buf[:0], at, Fault{Code: 0xC0000005, NParams: 2, Info0: 3, Info1: ^uintptr(0), PC: ^uintptr(0), InModule: true, Module: long, Thread: ^uint32(0), Flags: ^uint32(0)})
	if len(l) > LineBufSize {
		t.Fatalf("longest line %d > %d", len(l), LineBufSize)
	}
}

func TestBaseName(t *testing.T) {
	p := utf16.Encode([]rune("C:\\a\\b/ü.dll\x00junk"))
	if got := string(BaseName(make([]byte, 0, 16), p)); got != "?.dll" {
		t.Fatalf("%q", got)
	}
	if got := string(BaseName(make([]byte, 0, 3), utf16.Encode([]rune("abcdef")))); got != "abc" {
		t.Fatalf("cut at capacity: %q", got)
	}
}
