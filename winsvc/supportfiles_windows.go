// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"fmt"
	"io"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// SupportFiles: the two processes of files in a Remote Support session (`files`, and `files-action` for one
// rename or delete), started as on a managed PC (platform.StartFilesHelper, StartFilesActor) and with three
// things of their own:
//
//   - never elevated: where Windows gives the person signed in an elevated token, both get a lowered copy
//     (lowtoken_windows.go), and none at all where that fails;
//   - always the person who was signed in when the service started, looked at on the very token;
//   - they are known until they are really gone. The service deletes unfinished uploads when a process dies,
//     and the tool deletes our folder after the service: both need more than "it was told to end".
//
// The clipboard helper is started and ended by the same rules, from one of its own (supportclip_windows.go).
type SupportFiles struct {
	sid  uint32
	what string // for the log: "files" or "clipboard"
	logf func(string, ...any)

	mu     sync.Mutex
	who    string // the first person
	low    bool   // it was said in the log that the token is lowered
	closed bool
	procs  map[*filesProc]bool
}

// lateWait: how long start waits for a process that Close did not see. It was ended before it did anything.
const lateWait = time.Second

type filesProc struct {
	once sync.Once
	stop chan struct{} // closed: it is to end now, with what it started
	done chan struct{} // closed when nothing of it runs any more
}

func (h *SupportHost) Files(sid uint32) *SupportFiles {
	return h.persons(sid, "files")
}

func (h *SupportHost) persons(sid uint32, what string) *SupportFiles {
	return &SupportFiles{sid: sid, what: what, logf: h.Logf, procs: map[*filesProc]bool{}}
}

// Person: who is signed in at the session now.
func (f *SupportFiles) Person() (string, error) {
	who, err := (&platform{sid: f.sid}).FilesUser()
	if err == nil {
		f.mu.Lock()
		if f.who == "" {
			f.who = who
		}
		f.mu.Unlock()
	}
	return who, err
}

func (f *SupportFiles) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	return f.start((*platform).StartFilesHelper)
}

func (f *SupportFiles) StartActor(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	if user == "" {
		return nil, nil, nil, xfer.ErrNoUser
	}
	return f.start(func(p *platform) (io.ReadCloser, io.WriteCloser, func(), error) { return p.StartFilesActor(user) })
}

func (f *SupportFiles) start(how func(*platform) (io.ReadCloser, io.WriteCloser, func(), error)) (io.ReadCloser, io.WriteCloser, func(), error) {
	var made *filesProc
	p := &platform{sid: f.sid, logf: f.logf, asPerson: f.asPerson, started: func(proc, job windows.Handle) { made = f.watch(proc, job) }}
	out, in, end, err := how(p)
	if err != nil {
		return nil, nil, nil, err
	}
	var once sync.Once
	stop := func() { once.Do(func() { made.kill(); end() }) }
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed { // Close was first and did not see it
		stop()
		in.Close()
		out.Close()
		select { // who asked for it counts as running until this returns (SupportHost.Gone)
		case <-made.done:
		case <-time.After(lateWait):
			f.logf("support: a %s process that started during the end was still there after %s", f.what, lateWait)
		}
		return nil, nil, nil, xfer.ErrNoUser
	}
	return filesOut{out, made}, in, stop, nil
}

// filesOut is an xfer.Goner.
type filesOut struct {
	io.ReadCloser
	p *filesProc
}

func (o filesOut) Gone() bool {
	select {
	case <-o.p.done:
		return true
	default:
		return false
	}
}

// watch: proc is ours to close. The job stays the starter's, made for this one process; a second handle of it
// lives in here and ends with the process.
func (f *SupportFiles) watch(proc, job windows.Handle) *filesProc {
	p := &filesProc{stop: make(chan struct{}), done: make(chan struct{})}
	me := windows.CurrentProcess()
	var own windows.Handle
	if err := windows.DuplicateHandle(me, job, me, &own, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		own = 0
	}
	f.mu.Lock()
	f.procs[p] = true
	f.mu.Unlock()
	go func() {
		_, _ = windows.WaitForSingleObject(proc, windows.INFINITE)
		windows.CloseHandle(proc)
		// what it started itself (files-recycle) is in the job too. It cannot outlive it for long: a holder
		// that ended leaves it to end(), which the service calls for every answer and every failure
		for own != 0 && running(own) {
			time.Sleep(10 * time.Millisecond)
		}
		f.mu.Lock()
		delete(f.procs, p)
		f.mu.Unlock()
		close(p.done)
	}()
	go func() {
		select {
		case <-p.stop:
			if own != 0 {
				_ = windows.TerminateJobObject(own, 1) // our handle would keep it past the starter's
			}
			<-p.done
		case <-p.done:
		}
		if own != 0 {
			windows.CloseHandle(own)
		}
	}()
	return p
}

func running(job windows.Handle) bool {
	var i struct { // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
		_                        [4]int64
		_, _, activeProcesses, _ uint32
	}
	const basicAccounting = 1
	return windows.QueryInformationJobObject(job, basicAccounting, uintptr(unsafe.Pointer(&i)), uint32(unsafe.Sizeof(i)), nil) == nil && i.activeProcesses > 0
}

// kill: it ends now, and done says when it did.
func (p *filesProc) kill() { p.once.Do(func() { close(p.stop) }) }

// asPerson: see the top. It takes t's place: t is closed when another one comes back, or none.
func (f *SupportFiles) asPerson(t windows.Token) (windows.Token, error) {
	is, err := factsOf(t)
	if err != nil {
		t.Close()
		return 0, fmt.Errorf("the person's token: %w", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if is.user != f.who {
		t.Close()
		return 0, xfer.ErrOtherUser
	}
	if !is.elevated() {
		return t, nil
	}
	defer t.Close()
	low, err := lowered(t)
	if err != nil {
		none := "are no files"
		if f.what != "files" {
			none = "is no " + f.what
		}
		return 0, fmt.Errorf("the person's token is elevated and could not be lowered, so there %s: %w", none, err)
	}
	if !f.low {
		f.low = true
		f.logf("support: %s: the person's token is elevated: the %s processes get a lowered copy", f.what, f.what)
	}
	return low, nil
}

// end ends whatever runs now and does not wait.
func (f *SupportFiles) end() (all []*filesProc) {
	f.mu.Lock()
	for p := range f.procs {
		all = append(all, p)
	}
	f.mu.Unlock()
	for _, p := range all {
		p.kill()
	}
	return all
}

// Close ends whatever still runs and waits until it is gone, never longer than most.
func (f *SupportFiles) Close(most time.Duration) bool {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	all := f.end()
	late := time.After(most)
	for _, p := range all {
		select {
		case <-p.done:
		case <-late:
			return false
		}
	}
	return true
}
