// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// SupportHost starts the worker and the notice of a Remote Support session's temporary service
// (package supportsvc). The same ways as on a managed PC: the worker with this service's own token
// moved to the console session and cut down (startWorkerWith), the notice with the signed-in user's own
// token, both in jobs that end them with the service. Files, when the person agreed to them, are in
// supportfiles_windows.go, the clipboard helper in supportclip_windows.go.
type SupportHost struct {
	Logf func(string, ...any)
	left leaving
	clip *SupportFiles // nil: this session has no clipboard. Set before the first worker starts
}

// Gone waits until no worker, no notice and no clipboard helper this host started runs any more, never longer
// than most. The worker was told to end (SupportWorker.Kill); its notice ends when the worker's pipe closes.
// The clipboard helper is ended here, first: a request that waits for it would hold that pipe's end up.
func (h *SupportHost) Gone(most time.Duration) bool {
	clip := h.clipGone(most)
	gone := h.left.wait(most)
	return <-clip && gone
}

// spawnDir: where spawn starts its processes ("" = the install folder, as on a managed PC). The support
// folder is closed to users, and the notice runs as one: it would start in a folder it may not open.
var spawnDir string

func NewSupportHost(logf func(string, ...any)) (*SupportHost, error) {
	var err error
	if spawnDir, err = windows.GetSystemDirectory(); err != nil {
		return nil, fmt.Errorf("the system folder: %w", err)
	}
	return &SupportHost{Logf: logf}, nil
}

// SupportWorker is one running worker.
type SupportWorker struct {
	mu   sync.Mutex
	proc windows.Handle // 0 once it ended and was closed
	done chan uint32
}

// Done gives the exit code, once.
func (w *SupportWorker) Done() <-chan uint32 { return w.done }

// Kill ends it now; what it streamed and what it could type into ends with it.
func (w *SupportWorker) Kill() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.proc != 0 {
		_ = windows.TerminateProcess(w.proc, 0)
	}
}

// StartWorker: this program's `worker` in session sid with one pipe pair, served by srv until the
// worker is gone, and with a second one for files, served by files, unless that is nil.
func (h *SupportHost) StartWorker(sid uint32, srv *svcpipe.Server, files *xfer.Service) (*SupportWorker, error) {
	oursW, childR, err := pipePair(true)
	if err != nil {
		return nil, fmt.Errorf("pipes: %w", err)
	}
	oursR, childW, err := pipePair(false)
	if err != nil {
		windows.CloseHandle(oursW)
		windows.CloseHandle(childR)
		return nil, fmt.Errorf("pipes: %w", err)
	}
	args := []string{"worker", "-svc-in", fmt.Sprint(uintptr(childR)), "-svc-out", fmt.Sprint(uintptr(childW))}
	theirs, ours := []windows.Handle{childR, childW}, []windows.Handle{oursR, oursW}
	closeAll := func(hs []windows.Handle) {
		for _, h := range hs {
			windows.CloseHandle(h)
		}
	}
	if files != nil { // a file block never waits behind a notice, a renew or the question to let go
		for _, reads := range []bool{true, false} {
			our, their, err := pipePair(reads)
			if err != nil {
				closeAll(append(theirs, ours...))
				return nil, fmt.Errorf("files pipes: %w", err)
			}
			theirs, ours = append(theirs, their), append(ours, our)
		}
		args = append(args, "-files-in", fmt.Sprint(uintptr(theirs[2])), "-files-out", fmt.Sprint(uintptr(theirs[3])))
		if files.WhileLocked {
			args = append(args, "-files-while-locked")
		}
	}
	p, err := startWorkerWith(sid, args, theirs, h.Logf)
	closeAll(theirs)
	if err != nil {
		closeAll(ours)
		return nil, err
	}
	if files != nil {
		go func() {
			r, wr := os.NewFile(uintptr(ours[3]), "worker-files-out"), os.NewFile(uintptr(ours[2]), "worker-files-in")
			defer r.Close()
			defer wr.Close()
			_ = files.Serve(r, wr)
		}()
	}
	h.Logf("support: worker pid %d in Windows session %d", p.pid, sid)
	w := &SupportWorker{proc: p.proc, done: make(chan uint32, 1)}
	served, gone := h.left.one(), h.left.one()
	go func() {
		defer served() // a request that is being answered can still show a notice
		r, wr := os.NewFile(uintptr(oursR), "worker-out"), os.NewFile(uintptr(oursW), "worker-in")
		defer r.Close()
		defer wr.Close()
		_ = srv.Serve(r, wr) // its end also ends the notice
	}()
	go func() {
		code := uint32(1)
		_, _ = windows.WaitForSingleObject(p.proc, windows.INFINITE)
		_ = windows.GetExitCodeProcess(p.proc, &code)
		h.endClip() // nobody is left who asked it; before the next worker can start
		w.mu.Lock()
		windows.CloseHandle(p.proc)
		windows.CloseHandle(p.job) // held until here: it ends the worker with this process
		w.proc = 0
		w.mu.Unlock()
		gone()
		w.done <- code
	}()
	return w, nil
}

// LetGo runs this program's `let-go` in session sid, with the worker's token, and waits for it: what the technician
// held when a worker ended without letting go. It is ended when it takes longer than most.
func (h *SupportHost) LetGo(sid uint32, most time.Duration) (int, error) {
	p, err := startWorkerWith(sid, []string{LetGoVerb}, nil, h.Logf)
	if err != nil {
		return 0, err
	}
	defer p.End()
	if e, err := windows.WaitForSingleObject(p.proc, uint32(most/time.Millisecond)); err != nil || e != windows.WAIT_OBJECT_0 {
		return 0, fmt.Errorf("%s did not end within %s", LetGoVerb, most)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.proc, &code); err != nil {
		return 0, err
	}
	if code == LetGoFailed {
		return 0, errors.New("Windows refused it")
	}
	return int(code), nil
}

// Platform is svcpipe.Platform for one support worker. lang: the language of the support tool.
// personEnd: the person pressed End session on the notice. noticeLost: see noticeKeeper.
// pin: whose screen it is, a person's or Windows' sign-in screen.
func (h *SupportHost) Platform(sid uint32, pin svcpipe.Pin, lang string, personEnd, noticeLost func()) svcpipe.Platform {
	if pin == svcpipe.PinNobody { // nobody is there to miss it: the technician's window goes on without
		noticeLost = func() { h.Logf("support: the notice does not stay on Windows' sign-in screen") }
	}
	return &supportPlatform{h: h, sid: sid, pin: pin, lang: lang, keep: noticeKeeper{personEnd: personEnd, lost: noticeLost, logf: h.Logf}}
}

type supportPlatform struct {
	h    *SupportHost
	sid  uint32
	pin  svcpipe.Pin
	lang string
	keep noticeKeeper
}

func (p *supportPlatform) ShowNotice(en, el, mark string) (string, error) {
	text := en
	if p.lang == "el" {
		text = el
	}
	start := func() (noticeProc, error) { return p.notice(text, mark) }
	if p.pin == svcpipe.PinNobody {
		start = func() (noticeProc, error) { return p.noticeAtSignIn(text, mark) }
	}
	err := p.keep.show(start)
	if p.pin == svcpipe.PinNobody && err != nil {
		p.h.Logf("support: no notice on Windows' sign-in screen: %v", err)
		return "no_user", nil // nobody is signed in
	}
	if errors.Is(err, svcpipe.ErrNoUser) && p.pin != svcpipe.PinPerson {
		return "no_user", nil // the sign-in screen: nobody is there to read it
	}
	if err != nil {
		return "", err
	}
	return "shown", nil
}

// notice starts one, with the token of the person signed in, in a job of its own.
func (p *supportPlatform) notice(text, mark string) (noticeProc, error) {
	tok, env, err := userToken(p.sid)
	if err != nil {
		return nil, err
	}
	defer tok.Close()
	job, err := killOnCloseJob()
	if err != nil {
		return nil, err
	}
	sp, err := spawn(tok, job, []string{"notice", text, mark, p.lang}, 0, 0, nil, env, false, p.keep.logf)
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	return &noticeWindow{proc: sp.proc, job: job, gone: p.h.left.one()}, nil
}

// noticeAtSignIn starts one on Windows' sign-in screen. There is no user whose token it could have, and only a
// process of SYSTEM may draw there: it gets what the worker gets, the service's token with nearly every privilege deleted.
func (p *supportPlatform) noticeAtSignIn(text, mark string) (noticeProc, error) {
	w, err := startWorkerOn(`winsta0\Winlogon`, p.sid, []string{"notice", text, mark, p.lang}, nil, p.keep.logf)
	if err != nil {
		return nil, err
	}
	return &noticeWindow{proc: w.proc, job: w.job, gone: p.h.left.one()}, nil
}

type noticeWindow struct {
	proc, job windows.Handle
	gone      func()
}

func (n *noticeWindow) wait() uint32 {
	code := uint32(1)
	_, _ = windows.WaitForSingleObject(n.proc, windows.INFINITE)
	_ = windows.GetExitCodeProcess(n.proc, &code)
	windows.CloseHandle(n.proc)
	n.gone()
	return code
}

func (n *noticeWindow) end() { windows.CloseHandle(n.job) } // kill-on-close ends the notice

func (p *supportPlatform) EndNotice() { p.keep.end() }

// NudgeNotice: on a managed PC the notice opens again when text was put on the clipboard or read from it.
// Here it is left alone: it carries End session, which must not go away under the person's mouse because the
// technician pasted something. It said at the start that text can be copied.
func (p *supportPlatform) NudgeNotice() {}

func (p *supportPlatform) SASPolicy() string { return inject.PolicyWord() }
func (p *supportPlatform) CtrlAltDel() error { return inject.CtrlAltDel() }
