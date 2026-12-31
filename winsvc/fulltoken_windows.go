// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// The full rights of the person signed in, for files in Remote Support only, and only where config.json has
// files_wide. What they are used for, and against what: xfer/fullrights.go.
//
//   - the person's own token, never SYSTEM's: the administrators' group counts, and nothing else is added;
//   - no privilege but the one everybody has. SeBackup, SeDebug and the like open what the group does not;
//   - the environment is Windows' own. The person's is in their registry, where any plain program of theirs
//     could change what an administrator's process loads;
//   - the process also gets the person's plain token, only to be asked about.
//
// Whatever does not come out like that: the plain token, and files go on as they did.

type fullStart struct {
	tok   windows.Token
	plain windows.Token // can be inherited
	env   []uint16
}

func (s *fullStart) close() { s.tok.Close(); s.plain.Close() }

// full: plain is the token the process would get without all this. An error: there is none, and why.
func (f *SupportFiles) full(at uint32, plain windows.Token) (*fullStart, error) {
	var t windows.Token
	if err := windows.WTSQueryUserToken(at, &t); err != nil {
		return nil, fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer func() { t.Close() }()
	is, err := factsOf(t)
	if err != nil {
		return nil, err
	}
	if !is.elevated() {
		linked, err := t.GetLinkedToken()
		if err != nil {
			return nil, fmt.Errorf("this person has no fuller rights: %w", err)
		}
		t.Close()
		t = linked
	}
	f.mu.Lock()
	who := f.who
	f.mu.Unlock()
	s := &fullStart{}
	if s.tok, err = onlyTheGroup(t, who, at); err != nil {
		return nil, err
	}
	home, err := t.GetUserProfileDirectory()
	if err == nil {
		s.env, err = windowsOwnEnv(home)
	}
	if err == nil {
		sa := &windows.SecurityAttributes{InheritHandle: 1}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		err = windows.DuplicateTokenEx(plain, windows.TOKEN_QUERY, sa, windows.SecurityIdentification, windows.TokenImpersonation, &s.plain)
	}
	if err != nil {
		s.tok.Close()
		return nil, err
	}
	return s, nil
}

// onlyTheGroup: a copy of src without its privileges, read back.
func onlyTheGroup(src windows.Token, who string, sid uint32) (windows.Token, error) {
	var full windows.Token
	if err := windows.DuplicateTokenEx(src, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &full); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer full.Close()
	var t windows.Token
	if r, _, e := procCreateRestrictedToken.Call(uintptr(full), disableMaxPrivilege, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&t))); r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	is, err := factsOf(t)
	var in uint32
	if err == nil {
		var b []byte
		if b, err = tokenInfo(t, windows.TokenSessionId); err == nil {
			in = *(*uint32)(unsafe.Pointer(&b[0]))
			runtime.KeepAlive(b)
		}
	}
	if err == nil {
		err = is.onlyFull(who)
	}
	if err == nil && in != sid {
		err = fmt.Errorf("the token is of Windows session %d", in)
	}
	if err != nil {
		t.Close()
		return 0, err
	}
	return t, nil
}

// windowsOwnEnv: the block Windows gives a process of its own, with this person's folders. home is Windows' word
// (the list of profiles), not the text of a variable.
func windowsOwnEnv(home string) ([]uint16, error) {
	env, err := windows.Token(0).Environ(false)
	if err != nil {
		return nil, err
	}
	return envBlock(ownEnv(env, home)), nil
}

// more puts the person's full rights in place of what spawnHelper was given. nil: it stays as it was.
func (f *SupportFiles) more(at uint32, must bool) func(windows.Token) (*fullStart, error) {
	if !f.wide || f.what != "files" {
		return nil
	}
	return func(plain windows.Token) (*fullStart, error) {
		s, err := f.full(at, plain)
		f.mu.Lock()
		first := !f.said
		f.said = true
		f.mu.Unlock()
		if first && err == nil {
			f.logf("support: files: this person is an administrator: the full rights are used where the plain ones are not enough")
		} else if first {
			f.logf("support: files: with the person's plain rights only: %v", err)
		}
		if err != nil && must {
			return nil, xfer.ErrNoFullRights
		}
		return s, nil // nil: the plain ones
	}
}
