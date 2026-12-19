// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package crashlog

import (
	"errors"
	"os"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

// COMPILED, NEVER RUN on Windows yet: proven only by a worker that
// crashes on a PC and leaves its line.

var (
	k32                      = windows.NewLazySystemDLL("kernel32.dll")
	procSetUnhandledFilter   = k32.NewProc("SetUnhandledExceptionFilter")
	procWriteFile            = k32.NewProc("WriteFile")
	procGetModuleHandleExW   = k32.NewProc("GetModuleHandleExW")
	procGetModuleFileNameW   = k32.NewProc("GetModuleFileNameW")
	procGetCurrentThreadId   = k32.NewProc("GetCurrentThreadId")
	installed, fired         atomic.Bool
	logHandle                windows.Handle
	prevFilter               uintptr
	writeFile, modHandleEx   uintptr
	modFileName, curThreadID uintptr
	lineBuf                  [LineBufSize]byte
	pathBuf                  [261]uint16
	nameBuf                  [260]byte
	filterCallback           uintptr
)

// Install arms the crash line on f (the worker's log, already open) and
// sends Go's own stderr there. Once per process; later calls do nothing.
func Install(f *os.File) error {
	if f == nil {
		return errors.New("crashlog: no log file")
	}
	if !installed.CompareAndSwap(false, true) {
		return nil
	}
	for _, p := range []*windows.LazyProc{procSetUnhandledFilter, procWriteFile, procGetModuleHandleExW, procGetModuleFileNameW, procGetCurrentThreadId} {
		if err := p.Find(); err != nil {
			installed.Store(false)
			return err
		}
	}
	// Resolved now: the filter must not load or look anything up.
	writeFile, modHandleEx = procWriteFile.Addr(), procGetModuleHandleExW.Addr()
	modFileName, curThreadID = procGetModuleFileNameW.Addr(), procGetCurrentThreadId.Addr()
	logHandle = windows.Handle(f.Fd())
	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, logHandle); err != nil {
		installed.Store(false)
		return err
	}
	os.Stderr = f
	filterCallback = windows.NewCallback(filter)
	prevFilter, _, _ = procSetUnhandledFilter.Call(filterCallback)
	return nil
}

// filter is Windows' unhandled-exception filter: one line, then on to the
// filter before ours (if any) or to Windows' own end of the process.
func filter(ep *winabi.EXCEPTION_POINTERS) uintptr {
	if ep != nil && fired.CompareAndSwap(false, true) {
		er := ep.ExceptionRecord
		if er != nil {
			fl := Fault{Code: er.ExceptionCode, Flags: er.ExceptionFlags, PC: er.ExceptionAddress, NParams: er.NumberParameters}
			if fl.NParams >= 2 {
				fl.Info0, fl.Info1 = er.ExceptionInformation[0], er.ExceptionInformation[1]
			}
			tid, _, _ := syscall.SyscallN(curThreadID)
			fl.Thread = uint32(tid)
			var mod uintptr
			r, _, _ := syscall.SyscallN(modHandleEx,
				winabi.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|winabi.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				fl.PC, uintptr(unsafe.Pointer(&mod)))
			if r != 0 && mod != 0 {
				n, _, _ := syscall.SyscallN(modFileName, mod, uintptr(unsafe.Pointer(&pathBuf[0])), uintptr(len(pathBuf)-1))
				if n > 0 && n < uintptr(len(pathBuf)) {
					fl.Module = BaseName(nameBuf[:0], pathBuf[:n])
				} else {
					fl.Module = append(nameBuf[:0], "(name unreadable)"...)
				}
				fl.InModule, fl.ModBase = true, mod
			}
			line := AppendLine(lineBuf[:0], time.Now(), fl)
			var done uint32
			syscall.SyscallN(writeFile, uintptr(logHandle), uintptr(unsafe.Pointer(&line[0])), uintptr(len(line)), uintptr(unsafe.Pointer(&done)), 0)
		}
	}
	if prevFilter != 0 && prevFilter != filterCallback {
		r, _, _ := syscall.SyscallN(prevFilter, uintptr(unsafe.Pointer(ep)))
		return r
	}
	return winabi.EXCEPTION_CONTINUE_SEARCH
}
