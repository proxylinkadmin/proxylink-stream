// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package supportsvc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
)

func (h *windowsHost) Leftovers() Leftovers { return leftovers{h} }

type leftovers struct{ h *windowsHost }

// openOwn opens a service of the tool's. An error of ERROR_SERVICE_DOES_NOT_EXIST: there is none.
func openOwn(name string, access uint32) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(m, n, access)
}

func forget(s windows.Handle) error {
	if err := windows.DeleteService(s); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	return nil
}

// ForgetService deletes the entry this program runs under, and no other: it has to name our program, and this process.
func (l leftovers) ForgetService() error {
	s, err := openOwn(l.h.name, windows.DELETE|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(s)
	image, err := commandLine(s)
	if err != nil {
		return err
	}
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return err
	}
	if !ownImage(image) || st.ProcessId != windows.GetCurrentProcessId() {
		return fmt.Errorf("the entry %s is not this program's", l.h.name)
	}
	return forget(s)
}

func (leftovers) EndTunnel() (TunnelOwner, error) {
	s, err := openOwn(tunnelService, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_STOP|windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return TunnelNone, nil
	}
	if err != nil {
		return TunnelNone, err
	}
	defer windows.CloseServiceHandle(s)
	image, err := commandLine(s)
	if err != nil {
		return TunnelNone, err
	}
	if !tunnelIsOurs(image) {
		return TunnelForeign, nil
	}
	var st windows.SERVICE_STATUS
	stopErr := windows.ControlService(s, windows.SERVICE_CONTROL_STOP, &st) // refused while it starts, and when it has stopped
	return TunnelOurs, errors.Join(stopErr, forget(s))
}

// commandLine is what the service runs. The buffer is made of 8-byte pieces: Windows writes pointers into it.
func commandLine(s windows.Handle) (string, error) {
	var need uint32
	err := windows.QueryServiceConfig(s, nil, 0, &need)
	for errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buf := make([]uint64, need/8+1)
		c := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		if err = windows.QueryServiceConfig(s, c, uint32(len(buf)*8), &need); err == nil {
			image := windows.UTF16PtrToString(c.BinaryPathName)
			runtime.KeepAlive(buf)
			return image, nil
		}
	}
	return "", err
}

func (leftovers) Ours(dir string) error {
	if err := devkey.Ours(parentFolder); err != nil {
		return err
	}
	return devkey.Ours(dir)
}

func (leftovers) Remove(path string) error { return os.Remove(path) }

// CloseLog: Windows deletes no file that is open.
func (l leftovers) CloseLog() {
	if l.h.log != nil && l.h.log.File != nil {
		_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, 0) // the crash line's (package crashlog)
		_ = l.h.log.File.Close()
	}
}

var procDebugString = windows.NewLazySystemDLL("kernel32.dll").NewProc("OutputDebugStringW")

func (leftovers) Say(line string) { debugSay(line) }

func debugSay(line string) {
	if p, err := windows.UTF16PtrFromString(line + "\n"); err == nil {
		_, _, _ = procDebugString.Call(uintptr(unsafe.Pointer(p)))
	}
}

// Retire: Windows lets the file of a running program have another name.
func (leftovers) Retire() (string, error) {
	was := filepath.Join(Folder, ExeName)
	var b [4]byte
	_, _ = rand.Read(b[:])
	now := filepath.Join(Folder, RetiredPrefix+hex.EncodeToString(b[:])+".exe")
	var err error
	for try := 0; try < 20; try++ {
		if try > 0 {
			time.Sleep(250 * time.Millisecond) // a security program can hold it
		}
		if err = os.Rename(was, now); err == nil {
			return now, nil
		}
	}
	return was, err
}

func (leftovers) AtRestart(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}
