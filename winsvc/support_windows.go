// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// SupportHost starts the worker and the notice of a Remote Support session's temporary service
// (package supportsvc). The same ways as on a managed PC: the worker with this service's own token
// moved to the console session and cut down (startWorkerWith), the notice with the signed-in user's own
// token, both in jobs that end them with the service. What is not here: the files pipe and the
// clipboard helper.
type SupportHost struct{ Logf func(string, ...any) }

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

// StartWorker: this program's `worker` in session sid with ONE pipe pair, served by srv until the
// worker is gone.
func (h *SupportHost) StartWorker(sid uint32, srv *svcpipe.Server) (*SupportWorker, error) {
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
	p, err := startWorkerWith(sid, args, []windows.Handle{childR, childW}, h.Logf)
	windows.CloseHandle(childR)
	windows.CloseHandle(childW)
	if err != nil {
		windows.CloseHandle(oursR)
		windows.CloseHandle(oursW)
		return nil, err
	}
	h.Logf("support: worker pid %d in Windows session %d", p.pid, sid)
	w := &SupportWorker{proc: p.proc, done: make(chan uint32, 1)}
	go func() {
		r, wr := os.NewFile(uintptr(oursR), "worker-out"), os.NewFile(uintptr(oursW), "worker-in")
		defer r.Close()
		defer wr.Close()
		_ = srv.Serve(r, wr) // its end also ends the notice
	}()
	go func() {
		code := uint32(1)
		_, _ = windows.WaitForSingleObject(p.proc, windows.INFINITE)
		_ = windows.GetExitCodeProcess(p.proc, &code)
		w.mu.Lock()
		windows.CloseHandle(p.proc)
		windows.CloseHandle(p.job) // held until here: it ends the worker with this process
		w.proc = 0
		w.mu.Unlock()
		w.done <- code
	}()
	return w, nil
}

// Platform is svcpipe.Platform for one support worker. lang: the language of the support tool.
// personEnd: the person pressed End session on the notice. noticeLost: see noticeKeeper.
func (h *SupportHost) Platform(sid uint32, lang string, personEnd, noticeLost func()) svcpipe.Platform {
	return &supportPlatform{sid: sid, lang: lang, keep: noticeKeeper{personEnd: personEnd, lost: noticeLost, logf: h.Logf}}
}

type supportPlatform struct {
	sid  uint32
	lang string
	keep noticeKeeper
}

func (p *supportPlatform) ShowNotice(en, el, mark string) (string, error) {
	text := en
	if p.lang == "el" {
		text = el
	}
	err := p.keep.show(func() (noticeProc, error) { return p.notice(text, mark) })
	if errors.Is(err, svcpipe.ErrNoUser) {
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
	return &noticeWindow{proc: sp.proc, job: job}, nil
}

type noticeWindow struct{ proc, job windows.Handle }

func (n *noticeWindow) wait() uint32 {
	code := uint32(1)
	_, _ = windows.WaitForSingleObject(n.proc, windows.INFINITE)
	_ = windows.GetExitCodeProcess(n.proc, &code)
	windows.CloseHandle(n.proc)
	return code
}

func (n *noticeWindow) end() { windows.CloseHandle(n.job) } // kill-on-close ends the notice

func (p *supportPlatform) EndNotice() { p.keep.end() }

// NudgeNotice: nothing ever arrives on a support PC.
func (p *supportPlatform) NudgeNotice() {}

func (p *supportPlatform) SASPolicy() string { return inject.PolicyWord() }
func (p *supportPlatform) CtrlAltDel() error { return inject.CtrlAltDel() }

func (p *supportPlatform) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, errors.New("a support session has no clipboard")
}
