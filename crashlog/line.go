// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package crashlog makes a dying worker leave one line in worker.log.
//
// On one test PC the worker ended five times with exit code 0xC0000005
// and wrote nothing: its stderr goes nowhere (the service starts it with no
// handles), and the exit code itself says the fault was NOT on a goroutine's
// thread. Go's runtime handles a fault on its own threads: it prints a trace
// to stderr and exits with code 2 (runtime/signal_windows.go, winthrow ->
// exit(2), unless GOTRACEBACK=crash). For a thread Go did not make, its
// handler returns EXCEPTION_CONTINUE_SEARCH (sigtrampgo: gp == nil), and the
// process ends with the exception code. So the crash was on a native thread:
// Media Foundation's or NVIDIA's, not ours.
//
// What can be done from Go on Windows without cgo (Install, windows only):
//   - SetUnhandledExceptionFilter with a Go callback (windows.NewCallback).
//     Windows calls the filter for an exception nobody handled, on ANY thread,
//     after the vectored handlers (Go's among them) and the frame handlers
//     have declined. Go on amd64 installs no filter of its own (it uses
//     vectored handlers), so ours does not displace it. Go runs a callback
//     from a thread it did not make (it borrows an extra M; no cgo needed on
//     Windows). The filter writes one line and returns
//     EXCEPTION_CONTINUE_SEARCH, so Windows ends the process as before, with
//     the same exit code (the service's restart rule reads it).
//   - SetStdHandle(STD_ERROR_HANDLE) to the log: Go's runtime looks the
//     handle up at every write to fd 2, so a Go panic or fault trace lands in
//     worker.log instead of nowhere.
//   - NOT a vectored exception handler: it sees every FIRST-chance exception,
//     including the ones a driver or RPC raises and handles itself; it cannot
//     tell a fatal one.
//   - NOT runtime/debug.SetPanicOnFault: it turns a fault into a panic only in
//     Go code of the goroutine that set it. A fault inside a Windows or driver
//     DLL, on a thread Go did not make, never reaches it.
//
// The line is built here (portable, tested on Linux) without allocating:
// the filter runs on a thread that has just faulted.
package crashlog

import (
	"strconv"
	"time"
)

// LineBufSize is the room AppendLine needs at most (module name included).
const LineBufSize = 640

// Fault is what the filter read from the exception record. Module is the
// base name of the DLL or exe holding the faulting instruction (nil when
// none does: an unloaded DLL's address, a stray jump); ModBase its base.
type Fault struct {
	Code     uint32
	Flags    uint32
	PC       uintptr
	NParams  uint32
	Info0    uintptr // access violation: 0 read, 1 write, 8 execute
	Info1    uintptr // access violation: the address it tried
	Thread   uint32
	Module   []byte
	ModBase  uintptr
	InModule bool
}

func hex(dst []byte, v uint64) []byte {
	dst = append(dst, "0x"...)
	return strconv.AppendUint(dst, v, 16)
}

// AppendLine appends the crash line to dst (give it LineBufSize of room and
// it does not allocate).
func AppendLine(dst []byte, t time.Time, f Fault) []byte {
	dst = t.UTC().AppendFormat(dst, "2006/01/02 15:04:05.000000")
	dst = append(dst, " UTC CRASH: native exception "...)
	dst = hex(dst, uint64(f.Code))
	switch f.Code {
	case 0xC0000005:
		dst = append(dst, " (access violation"...)
		if f.NParams >= 2 {
			switch f.Info0 {
			case 0:
				dst = append(dst, ", read of "...)
			case 1:
				dst = append(dst, ", write to "...)
			case 8:
				dst = append(dst, ", execute at "...)
			default:
				dst = append(dst, ", access "...)
				dst = strconv.AppendUint(dst, uint64(f.Info0), 10)
				dst = append(dst, " at "...)
			}
			dst = hex(dst, uint64(f.Info1))
		}
		dst = append(dst, ')')
	case 0xC0000094:
		dst = append(dst, " (integer divide by zero)"...)
	case 0xC00000FD:
		dst = append(dst, " (stack overflow)"...)
	case 0xC0000409:
		dst = append(dst, " (stack buffer overrun / fail fast)"...)
	}
	dst = append(dst, " at "...)
	dst = hex(dst, uint64(f.PC))
	if f.InModule {
		dst = append(dst, " in "...)
		dst = append(dst, f.Module...)
		dst = append(dst, '+')
		dst = hex(dst, uint64(f.PC-f.ModBase))
	} else {
		dst = append(dst, " in no loaded module (an unloaded DLL, or a jump to nowhere)"...)
	}
	dst = append(dst, ", thread "...)
	dst = strconv.AppendUint(dst, uint64(f.Thread), 10)
	dst = append(dst, ", flags "...)
	dst = hex(dst, uint64(f.Flags))
	dst = append(dst, "; Windows ends the worker with this code now\n"...)
	return dst
}

// BaseName cuts a UTF-16 path to its last element as ASCII bytes into dst
// (anything outside printable ASCII becomes '?'), without allocating.
func BaseName(dst []byte, path []uint16) []byte {
	start := 0
	for i, c := range path {
		if c == 0 {
			path = path[:i]
			break
		}
		if c == '\\' || c == '/' {
			start = i + 1
		}
	}
	for _, c := range path[start:] {
		if len(dst) == cap(dst) {
			break
		}
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		dst = append(dst, byte(c))
	}
	return dst
}
