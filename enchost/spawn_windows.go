// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package enchost

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/winproc"
)

// HostSpawn starts the encoder host the way every child of ours starts
// (winproc): suspended, in a job of ITS OWN before its first instruction,
// with only its three pipe ends inherited, under a restricted token (level),
// in the install folder.
//
// The job: KILL_ON_JOB_CLOSE + ACTIVE_PROCESS = 1, its handle
// not inheritable and held only by this worker. Any end of the worker (its
// own crash, the restart policy, the console-session switch that
// TerminateProcess-es it) closes that handle and Windows ends the child,
// also a child stuck in a driver's teardown that never reads its input
// again. The child cannot start a process (vendor code included). It is
// nested in the service's job (Windows 8 and later).
func HostSpawn(exe string, args []string, launch Launch, logf func(string, ...any)) Spawn {
	return func() (Proc, error) { return hostStart(exe, args, launch, logf) }
}

func hostStart(exe string, args []string, launch Launch, logf func(string, ...any)) (Proc, error) {
	level := launch.Level
	var closeLater []windows.Handle
	fail := func(err error) (Proc, error) {
		for _, h := range closeLater {
			windows.CloseHandle(h)
		}
		return nil, err
	}
	toChild, childIn, err := winproc.PipePair(true)
	if err != nil {
		return fail(err)
	}
	closeLater = append(closeLater, toChild, childIn)
	fromChild, childOut, err := winproc.PipePair(false)
	if err != nil {
		return fail(err)
	}
	closeLater = append(closeLater, fromChild, childOut)
	errR, childErr, err := winproc.PipePair(false)
	if err != nil {
		return fail(err)
	}
	closeLater = append(closeLater, errR, childErr)
	// At low-deny-desk and low-desk the child gets a private desktop
	// (winproc.NewPrivateDesktop), as two inherited handles AND by name. At
	// low-deny-desk because B's token cannot open winsta0\default by name
	// (user32 then ends it with 0xC0000142 before main); at low-desk (A's
	// token) so the console user cannot reach it with
	// messages or hooks.
	var desk *winproc.Desk
	var extra []windows.Handle
	deskName := ""
	if level.PrivateDesktop() {
		desk, err = winproc.NewPrivateDesktop()
		switch {
		case err != nil && launch.FallbackLow && level == TokenLowDesk:
			// The default's fallback. The child starts at A on the
			// user's desktop; said and counted, never silent.
			desktopFallbacks.Add(1)
			// on a goroutine: a log that blocks must not hold the capture thread in "starting the child"
			go logf("encoder host: private desktop not made (%v): this child runs at low (level A, on the user's desktop)", err)
			level, desk = TokenLow, nil
		case err != nil:
			return fail(fmt.Errorf("private desktop: %w", err))
		default:
			defer desk.Close() // the child has its copies after Start
			extra = []windows.Handle{desk.Winsta, desk.Desktop}
			deskName = desk.Name
		}
	}
	tok, err := childToken(level)
	if err != nil {
		return fail(err)
	}
	defer tok.Close()
	job, err := winproc.KillOnCloseJob(true)
	if err != nil {
		return fail(err)
	}
	closeLater = append(closeLater, job)
	sp, err := winproc.Start(winproc.Opts{Token: tok, Job: job, Exe: exe, Args: args,
		Dir:   filepath.Dir(exe), // chosen: the install folder, never inherited
		Stdin: childIn, Stdout: childOut, Stderr: childErr, NoWindow: true, Detached: launch.Detached,
		Desktop: deskName, DesktopEmpty: desk != nil && launch.HandlesOnly, Extra: extra})
	if err != nil {
		return fail(err)
	}
	// the child has its copies; ours of its ends go, so its exit ends our reads
	windows.CloseHandle(childIn)
	windows.CloseHandle(childOut)
	windows.CloseHandle(childErr)
	p := &winProc{proc: sp.Proc, job: job, pid: int(sp.Pid),
		in: os.NewFile(uintptr(toChild), "enchost-in"), out: os.NewFile(uintptr(fromChild), "enchost-out"),
		logDone: make(chan struct{})}
	er := os.NewFile(uintptr(errR), "enchost-err")
	pid := p.pid
	go func() {
		defer close(p.logDone)
		defer er.Close()
		copyLines(er, func(line string) { logf("encoder host %d: %s", pid, line) })
	}()
	return p, nil
}

type winProc struct {
	proc, job windows.Handle
	pid       int
	in, out   *os.File
	logDone   chan struct{}
	mu        sync.Mutex
	ended     bool // the job handle is closed
}

func (p *winProc) Pid() int              { return p.pid }
func (p *winProc) Stdin() io.WriteCloser { return p.in }
func (p *winProc) Stdout() io.Reader     { return p.out }

// Kill ends everything in the child's job (the child: it may start nothing).
func (p *winProc) Kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ended {
		_ = windows.TerminateJobObject(p.job, 1)
	}
}

// Wait returns the exit code once the child ended (an exception code such as
// 0xC0000005 when it crashed). Its log lines are copied first, so the
// child's own crash line lands before the worker's line about its end.
func (p *winProc) Wait() (int, error) {
	if _, err := windows.WaitForSingleObject(p.proc, windows.INFINITE); err != nil {
		return -1, err
	}
	<-p.logDone
	var code uint32
	err := windows.GetExitCodeProcess(p.proc, &code)
	p.mu.Lock()
	p.ended = true
	windows.CloseHandle(p.job) // nothing left in it
	windows.CloseHandle(p.proc)
	p.mu.Unlock()
	p.in.Close()
	p.out.Close()
	if err != nil {
		return -1, err
	}
	return int(code), nil
}

var (
	modadvapi32               = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = modadvapi32.NewProc("CreateRestrictedToken")
)

const (
	disableMaxPrivilege = 0x1 // DISABLE_MAX_PRIVILEGE: all but SeChangeNotifyPrivilege
	writeRestricted     = 0x8 // WRITE_RESTRICTED: restricting SIDs checked for writes only
)

// childDefaultDACL is the low-wr token's default DACL: what the
// child makes without a security descriptor of its own is granted to SYSTEM
// (the normal access check) AND RESTRICTED (the write-restricted check), so
// it can write its own objects and nothing else that does not name
// RESTRICTED. SDDL "RC" is S-1-5-12.
const childDefaultDACL = "D:(A;;GA;;;SY)(A;;GA;;;RC)"

// childToken makes the encoder host's primary token from the worker's own:
// a restricted copy (CreateProcessAsUser accepts a
// restricted version of the caller's token without SeAssignPrimaryToken),
// every privilege but SeChangeNotify removed, integrity Low; at TokenLowDeny
// the SYSTEM and Administrators SIDs deny-only; at TokenLowWR write-restricted
// to RESTRICTED with the default DACL above. Same session as the worker.
func childToken(level TokenLevel) (windows.Token, error) {
	var cur windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|
		windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &cur); err != nil {
		return 0, err
	}
	defer cur.Close()
	flags := uintptr(disableMaxPrivilege)
	var deny, restrict []windows.SIDAndAttributes
	switch level {
	case TokenLowDeny, TokenLowDenyDesk:
		for _, k := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
			s, err := windows.CreateWellKnownSid(k)
			if err != nil {
				return 0, err
			}
			deny = append(deny, windows.SIDAndAttributes{Sid: s})
		}
	case TokenLowWR:
		s, err := windows.CreateWellKnownSid(windows.WinRestrictedCodeSid)
		if err != nil {
			return 0, err
		}
		restrict = append(restrict, windows.SIDAndAttributes{Sid: s})
		flags |= writeRestricted
	}
	var dp, rp uintptr
	if len(deny) > 0 {
		dp = uintptr(unsafe.Pointer(&deny[0]))
	}
	if len(restrict) > 0 {
		rp = uintptr(unsafe.Pointer(&restrict[0]))
	}
	var rt windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(cur), flags, uintptr(len(deny)), dp,
		0, 0, uintptr(len(restrict)), rp, uintptr(unsafe.Pointer(&rt)))
	runtime.KeepAlive(deny)
	runtime.KeepAlive(restrict)
	if r == 0 {
		return 0, errors.Join(errors.New("CreateRestrictedToken"), e)
	}
	if level == TokenLowWR {
		sd, err := windows.SecurityDescriptorFromString(childDefaultDACL)
		if err != nil {
			rt.Close()
			return 0, errors.Join(errors.New("default DACL"), err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			rt.Close()
			return 0, errors.Join(errors.New("default DACL"), err)
		}
		td := tokenDefaultDacl{DefaultDacl: dacl}
		if err := windows.SetTokenInformation(rt, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&td)), uint32(unsafe.Sizeof(td))); err != nil {
			rt.Close()
			return 0, errors.Join(errors.New("set default DACL"), err)
		}
		runtime.KeepAlive(sd)
	}
	low, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		rt.Close()
		return 0, err
	}
	tml := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(rt, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&tml)), tml.Size()); err != nil {
		rt.Close()
		return 0, errors.Join(errors.New("set integrity Low"), err)
	}
	return rt, nil
}

// tokenDefaultDacl is TOKEN_DEFAULT_DACL.
type tokenDefaultDacl struct {
	DefaultDacl *windows.ACL
}
