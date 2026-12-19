// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winproc

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemOnlySDDL: pipes no one but SYSTEM may open by name. A child
// gets its end by inheritance through the handle list, never by opening it;
// an inherited handle is not checked against this again, so a child running
// under a lesser token still uses its end.
const systemOnlySDDL = "D:P(A;;GA;;;SY)"

// PipePair: one anonymous pipe. The child's end is made inheritable, ours is
// not. childReads: the child reads (we write), else the child writes.
func PipePair(childReads bool) (ours, child windows.Handle, err error) {
	sd, err := windows.SecurityDescriptorFromString(systemOnlySDDL)
	if err != nil {
		return 0, 0, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, &sa, 0); err != nil {
		return 0, 0, err
	}
	ours, child = w, r
	if !childReads {
		ours, child = r, w
	}
	if err := windows.SetHandleInformation(child, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(w)
		return 0, 0, err
	}
	return ours, child, nil
}

// KillOnCloseJob: a job object whose processes all end when its last handle
// closes. The handle is NOT inheritable (no SECURITY_ATTRIBUTES): only the
// process that made it holds it, so ANY end of that process (exit, crash,
// TerminateProcess) closes it and ends what is in the job. oneProcess also
// sets JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1: the process in it cannot start
// another (vendor code included).
func KillOnCloseJob(oneProcess bool) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if oneProcess {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		info.BasicLimitInformation.ActiveProcessLimit = 1
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// createMu: one process creation at a time, so an inheritable handle made
// for one child never leaks into another (the handle list is the first
// guard, this the second).
var createMu sync.Mutex

// Opts is one process to start.
type Opts struct {
	Token   windows.Token // the new process's primary token
	Job     windows.Handle
	Exe     string
	Args    []string // after the exe
	Dir     string   // chosen, never inherited
	Desktop string   // "" = the parent's (lpDesktop NULL)
	// DesktopEmpty: lpDesktop is an EMPTY string, not NULL, so the
	// process connects through its inherited window station and desktop
	// handles (Desktop is then ignored)
	DesktopEmpty bool
	// Stdin, Stdout, Stderr: 0 = none. Each given one is in the handle list.
	Stdin, Stdout, Stderr windows.Handle
	Extra                 []windows.Handle // more handles to inherit
	Env                   *uint16          // nil = the CALLER's environment (CreateProcessAsUser's rule)
	NoWindow              bool
	// Detached: DETACHED_PROCESS, no console at all (no console
	// connection in kernelbase's initialisation, no conhost); NoWindow is
	// then not used.
	Detached bool
}

// Started is a process that runs (resumed, in its job).
type Started struct {
	Proc windows.Handle
	Pid  uint32
}

// Start creates the process suspended, assigns it to o.Job, then resumes
// it: it never runs an instruction outside the job.
func Start(o Opts) (*Started, error) {
	if o.Job == 0 || o.Dir == "" {
		return nil, fmt.Errorf("winproc: a job and a folder are required")
	}
	cl := syscall.EscapeArg(o.Exe)
	for _, a := range o.Args {
		cl += " " + syscall.EscapeArg(a)
	}
	clp, err := windows.UTF16PtrFromString(cl)
	if err != nil {
		return nil, err
	}
	exep, err := windows.UTF16PtrFromString(o.Exe)
	if err != nil {
		return nil, err
	}
	dirp, err := windows.UTF16PtrFromString(o.Dir)
	if err != nil {
		return nil, err
	}
	var six windows.StartupInfoEx
	six.Cb = uint32(unsafe.Sizeof(six))
	if o.DesktopEmpty {
		six.Desktop, _ = windows.UTF16PtrFromString("")
	} else if o.Desktop != "" {
		six.Desktop, _ = windows.UTF16PtrFromString(o.Desktop)
	}
	six.Flags = windows.STARTF_USESHOWWINDOW
	six.ShowWindow = windows.SW_HIDE
	var handles []windows.Handle
	if o.Stdin != 0 || o.Stdout != 0 || o.Stderr != 0 {
		six.Flags |= windows.STARTF_USESTDHANDLES
		six.StdInput, six.StdOutput, six.StdErr = o.Stdin, o.Stdout, o.Stderr
		for _, h := range []windows.Handle{o.Stdin, o.Stdout, o.Stderr} {
			if h != 0 {
				handles = append(handles, h)
			}
		}
	}
	handles = append(handles, o.Extra...)
	inherit := false
	var al *windows.ProcThreadAttributeListContainer
	if len(handles) > 0 {
		inherit = true
		if al, err = windows.NewProcThreadAttributeList(1); err != nil {
			return nil, err
		}
		defer al.Delete()
		if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
			return nil, err
		}
		six.ProcThreadAttributeList = al.List()
	}
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)
	if al != nil {
		flags |= windows.EXTENDED_STARTUPINFO_PRESENT
	} else {
		six.Cb = uint32(unsafe.Sizeof(six.StartupInfo))
	}
	if o.Detached {
		flags |= windows.DETACHED_PROCESS
	} else if o.NoWindow {
		flags |= windows.CREATE_NO_WINDOW
	}
	var pi windows.ProcessInformation
	createMu.Lock()
	err = windows.CreateProcessAsUser(o.Token, exep, clp, nil, nil, inherit, flags, o.Env, dirp, &six.StartupInfo, &pi)
	createMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	defer windows.CloseHandle(pi.Thread)
	if err := windows.AssignProcessToJobObject(o.Job, pi.Process); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return nil, err
	}
	return &Started{Proc: pi.Process, Pid: pi.ProcessId}, nil
}
