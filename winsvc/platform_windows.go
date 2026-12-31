// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package winsvc

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winproc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// ServiceConfig: what the service needs to check a grant itself.
type ServiceConfig struct {
	GrantPub ed25519.PublicKey
	Device   string
	Skew     time.Duration
	// Product: set on a PC the product's install job installed (the service then checks
	// the server's PLSG grants itself, svcpipe/product.go).
	Product *svcpipe.Product
	// health (device signals): the service loop's HealthBoard, set by Execute; the pipe answers
	// the worker's health question from it.
	health *HealthBoard
}

// pipePair, createMu, the suspended start and the job: one copy, in winproc
// (the worker starts the encoder host the same way).
func pipePair(childReads bool) (ours, child windows.Handle, err error) {
	return winproc.PipePair(childReads)
}

type spawned struct {
	proc windows.Handle
	pid  uint32
}

// spawn: exe with args under tok in the console session's winsta0\default,
// created suspended and put in job before it runs, given ONLY the handles in
// inherit (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). stdin/stdout: 0 = none.
func spawn(tok windows.Token, job windows.Handle, args []string, stdin, stdout windows.Handle, extra []windows.Handle, env *uint16, noWindow bool, logf func(string, ...any)) (*spawned, error) {
	return spawnOn(`winsta0\default`, tok, job, args, stdin, stdout, extra, env, noWindow, logf)
}

func spawnOn(desktop string, tok windows.Token, job windows.Handle, args []string, stdin, stdout windows.Handle, extra []windows.Handle, env *uint16, noWindow bool, logf func(string, ...any)) (*spawned, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(exe) // the install folder (admins only), never the user's profile
	if spawnDir != "" {
		dir = spawnDir
	}
	sp, err := winproc.Start(winproc.Opts{Token: tok, Job: job, Exe: exe, Args: args,
		Dir:     dir,
		Desktop: desktop, Stdin: stdin, Stdout: stdout, Extra: extra, Env: env, NoWindow: noWindow,
		LeaveOuterJob: true, Logf: logf})
	if err != nil {
		return nil, err
	}
	return &spawned{proc: sp.Proc, pid: sp.Pid}, nil
}

// spawnHelper: a helper with its two pipe ends. It is ended through its job, so the handle of the process
// itself is closed at once: the service would else keep one for every helper it ever started.
func (p *platform) spawnHelper(tok windows.Token, job windows.Handle, args []string, stdin, stdout windows.Handle, env *uint16) error {
	var extra []windows.Handle
	if p.more != nil {
		f, err := p.more(tok)
		if err != nil {
			return err
		}
		if f != nil {
			defer f.close()
			tok, env, extra = f.tok, &f.env[0], []windows.Handle{windows.Handle(f.plain)}
			args = append(args, "-plain", fmt.Sprint(uintptr(f.plain)))
		}
	}
	sp, err := spawn(tok, job, args, stdin, stdout, extra, env, true, p.logf)
	if err == nil && p.started != nil {
		p.started(sp.proc, job)
	} else if err == nil {
		windows.CloseHandle(sp.proc)
	}
	return err
}

// person: the token the files processes and the clipboard helper get, which takes t's place. On a managed PC it is t.
func (p *platform) person(t windows.Token) (windows.Token, error) {
	if p.asPerson == nil {
		return t, nil
	}
	return p.asPerson(t)
}

// userToken: the console user's OWN token (WTSQueryUserToken; the service
// holds SeTcbPrivilege as LocalSystem). Never the linked (elevated) token: who
// may have that one is said in fulltoken_windows.go.
func userToken(sid uint32) (windows.Token, *uint16, error) {
	var t windows.Token
	if err := windows.WTSQueryUserToken(sid, &t); err != nil {
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			return 0, nil, svcpipe.ErrNoUser
		}
		return 0, nil, fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	env, err := t.Environ(false)
	if err != nil {
		t.Close()
		return 0, nil, err
	}
	blk := envBlock(env)
	return t, &blk[0], nil
}

func envBlock(env []string) []uint16 {
	var b []uint16
	for _, e := range env {
		u, _ := windows.UTF16FromString(e)
		b = append(b, u...)
	}
	return append(b, 0)
}

// platform is svcpipe.Platform for ONE worker's console session.
type platform struct {
	sid    uint32
	logf   func(string, ...any)
	mu     sync.Mutex
	notice windows.Handle // the notice's job
	args   [3]string      // its text (en, el) and mark, for NudgeNotice
	gen    uint64         // which notice is the current one
	closed bool           // the current notice ended on the PC (not by us)
	// The files and the clipboard of a support session only (supportfiles_windows.go), nil on a managed PC. started gets
	// the process handle spawnHelper would close, and closes it; job is the caller's.
	asPerson func(windows.Token) (windows.Token, error)
	more     func(plain windows.Token) (*fullStart, error) // the person's full rights (fulltoken_windows.go)
	started  func(proc, job windows.Handle)
}

func (p *platform) ShowNotice(en, el, mark string) (string, error) {
	p.EndNotice()
	tok, env, err := userToken(p.sid)
	if errors.Is(err, svcpipe.ErrNoUser) {
		return "no_user", nil
	}
	if err != nil {
		return "", err
	}
	defer tok.Close()
	job, err := killOnCloseJob()
	if err != nil {
		return "", err
	}
	sp, err := spawn(tok, job, []string{"notice", en, el, mark}, 0, 0, nil, env, false, p.logf)
	if err != nil {
		windows.CloseHandle(job)
		return "", err
	}
	p.mu.Lock()
	p.notice = job
	p.args = [3]string{en, el, mark}
	p.gen++
	p.closed = false
	gen := p.gen
	p.mu.Unlock()
	// The watcher owns the process handle. A notice that ends while it is
	// still the current one was closed on the PC (Task Manager, by the
	// person or by a technician's hands on the mouse): said in the log,
	// never started again by itself.
	go func(proc windows.Handle) {
		windows.WaitForSingleObject(proc, windows.INFINITE)
		windows.CloseHandle(proc)
		p.mu.Lock()
		mine := p.gen == gen && p.notice != 0
		if mine {
			p.closed = true
		}
		p.mu.Unlock()
		if mine {
			p.logf("service: the notice was closed on the PC while the session is open")
		}
	}(sp.proc)
	return "shown", nil
}

// NudgeNotice: the same notice again, as a new process, which opens for
// notice.UnfoldFor. Only while the current one is still running.
func (p *platform) NudgeNotice() {
	p.mu.Lock()
	ok := p.notice != 0 && !p.closed
	a := p.args
	p.mu.Unlock()
	if !ok {
		return
	}
	if _, err := p.ShowNotice(a[0], a[1], a[2]); err != nil {
		p.logf("service: notice (again): %v", err)
	}
}

func (p *platform) EndNotice() {
	p.mu.Lock()
	j := p.notice
	p.notice = 0
	p.gen++
	p.mu.Unlock()
	if j != 0 {
		windows.CloseHandle(j) // kill-on-close ends the notice
	}
}

func (p *platform) SASPolicy() string { return inject.PolicyWord() }
func (p *platform) CtrlAltDel() error { return inject.CtrlAltDel() }

func (p *platform) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if !inject.Available {
		return nil, nil, nil, errors.New("the clipboard is not in this build")
	}
	tok, env, err := userToken(p.sid)
	if err != nil {
		return nil, nil, nil, err
	}
	if tok, err = p.person(tok); err != nil {
		return nil, nil, nil, err
	}
	defer tok.Close()
	toHelper, helperIn, err := pipePair(true)
	if err != nil {
		return nil, nil, nil, err
	}
	fromHelper, helperOut, err := pipePair(false)
	if err != nil {
		windows.CloseHandle(toHelper)
		windows.CloseHandle(helperIn)
		return nil, nil, nil, err
	}
	job, err := killOnCloseJob()
	if err == nil {
		err = p.spawnHelper(tok, job, []string{"clipboard"}, helperIn, helperOut, env)
	}
	windows.CloseHandle(helperIn) // ours to close in every case: the child has its copies
	windows.CloseHandle(helperOut)
	if err != nil {
		if job != 0 {
			windows.CloseHandle(job)
		}
		windows.CloseHandle(toHelper)
		windows.CloseHandle(fromHelper)
		return nil, nil, nil, err
	}
	r := os.NewFile(uintptr(fromHelper), "helper-out")
	w := os.NewFile(uintptr(toHelper), "helper-in")
	return r, w, func() { windows.CloseHandle(job) }, nil
}

// StartFilesHelper: `streamer.exe files` with the console user's OWN
// token (never the linked elevated one), in a kill-on-close job,
// its stdin and stdout the only handles it gets (the same pipes as the
// clipboard helper's: SYSTEM-only descriptors, the handle list). The rules
// are xfer.Service's, in this process; the helper only does the user's
// file calls.
func (p *platform) StartFilesHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	tok, env, err := userToken(p.sid)
	if errors.Is(err, svcpipe.ErrNoUser) {
		return nil, nil, nil, xfer.ErrNoUser
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if tok, err = p.person(tok); err != nil {
		return nil, nil, nil, err
	}
	defer tok.Close()
	toHelper, helperIn, err := pipePair(true)
	if err != nil {
		return nil, nil, nil, err
	}
	fromHelper, helperOut, err := pipePair(false)
	if err != nil {
		windows.CloseHandle(toHelper)
		windows.CloseHandle(helperIn)
		return nil, nil, nil, err
	}
	job, err := killOnCloseJob()
	if err == nil {
		err = p.spawnHelper(tok, job, []string{"files"}, helperIn, helperOut, env)
	}
	windows.CloseHandle(helperIn)
	windows.CloseHandle(helperOut)
	if err != nil {
		if job != 0 {
			windows.CloseHandle(job)
		}
		windows.CloseHandle(toHelper)
		windows.CloseHandle(fromHelper)
		return nil, nil, nil, err
	}
	r := os.NewFile(uintptr(fromHelper), "files-helper-out")
	w := os.NewFile(uintptr(toHelper), "files-helper-in")
	return r, w, func() { windows.CloseHandle(job) }, nil
}

// StartFilesActor (Files): `streamer.exe files-action`, the one-shot
// process of ONE rename or delete, beside the files helper and started as it is:
// the console user's OWN token (never the elevated one), stdin and stdout the only
// handles. Two things are its own: the job allows TWO processes (a delete to the
// bin starts a second one), and the token's user must be
// user, the one the session's files are bound to, looked at on the very token the
// process gets.
func (p *platform) StartFilesActor(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	tok, env, err := userToken(p.sid)
	if errors.Is(err, svcpipe.ErrNoUser) {
		return nil, nil, nil, xfer.ErrNoUser
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if tok, err = p.person(tok); err != nil {
		return nil, nil, nil, err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, nil, nil, err
	}
	if user != "" && u.User.Sid.String() != user {
		return nil, nil, nil, xfer.ErrOtherUser
	}
	toActor, actorIn, err := pipePair(true)
	if err != nil {
		return nil, nil, nil, err
	}
	fromActor, actorOut, err := pipePair(false)
	if err != nil {
		windows.CloseHandle(toActor)
		windows.CloseHandle(actorIn)
		return nil, nil, nil, err
	}
	job, err := winproc.KillOnCloseJobOf(2)
	if err == nil {
		err = p.spawnHelper(tok, job, []string{"files-action"}, actorIn, actorOut, env)
	}
	windows.CloseHandle(actorIn)
	windows.CloseHandle(actorOut)
	if err != nil {
		if job != 0 {
			windows.CloseHandle(job)
		}
		windows.CloseHandle(toActor)
		windows.CloseHandle(fromActor)
		return nil, nil, nil, err
	}
	r := os.NewFile(uintptr(fromActor), "files-actor-out")
	w := os.NewFile(uintptr(toActor), "files-actor-in")
	return r, w, func() { windows.CloseHandle(job) }, nil
}

// FilesStarters: how the service starts the files helper and the files action for
// session sid, and whom it finds there. For a test program
// on a real PC only, which must start them as the service does.
func FilesStarters(sid uint32) (helper func() (io.ReadCloser, io.WriteCloser, func(), error),
	actor func(string) (io.ReadCloser, io.WriteCloser, func(), error), user func() (string, error)) {
	p := &platform{sid: sid, logf: func(string, ...any) {}}
	return p.StartFilesHelper, p.StartFilesActor, p.FilesUser
}

// FilesUser (the files gate's Service.User): the SID of the user signed in
// at this worker's session now. The session's files are bound to the user its
// first files helper ran as; another user at the same session (a sign-out and
// a sign-in while the stream lasts) gets no files from it.
func (p *platform) FilesUser() (string, error) {
	var t windows.Token
	if err := windows.WTSQueryUserToken(p.sid, &t); err != nil {
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			return "", xfer.ErrNoUser
		}
		return "", fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// workerPipes: the worker's two ends (it reads svcToWorker, writes
// workerToSvc), as handle numbers on its command line.
type workerPipes struct {
	oursR, oursW   windows.Handle // service reads, service writes
	childR, childW windows.Handle
	// A second pair for files only, so a file block never waits behind
	// (or holds) a notice, a renew or Ctrl+Alt+Del on the first.
	filesR, filesW           windows.Handle
	childFilesR, childFilesW windows.Handle
}

func newWorkerPipes() (*workerPipes, error) {
	var p workerPipes
	var err error
	if p.oursW, p.childR, err = pipePair(true); err != nil {
		return nil, err
	}
	if p.oursR, p.childW, err = pipePair(false); err != nil {
		windows.CloseHandle(p.oursW)
		windows.CloseHandle(p.childR)
		return nil, err
	}
	if p.filesW, p.childFilesR, err = pipePair(true); err != nil {
		p.closeAll()
		return nil, err
	}
	if p.filesR, p.childFilesW, err = pipePair(false); err != nil {
		windows.CloseHandle(p.filesW)
		windows.CloseHandle(p.childFilesR)
		p.closeAll()
		return nil, err
	}
	return &p, nil
}

func (p *workerPipes) closeAll() {
	for _, h := range []windows.Handle{p.oursR, p.oursW, p.childR, p.childW} {
		windows.CloseHandle(h)
	}
}

func (p *workerPipes) args() []string {
	return []string{"-svc-in", fmt.Sprint(uintptr(p.childR)), "-svc-out", fmt.Sprint(uintptr(p.childW)),
		"-files-in", fmt.Sprint(uintptr(p.childFilesR)), "-files-out", fmt.Sprint(uintptr(p.childFilesW))}
}

func (p *workerPipes) childHandles() []windows.Handle {
	return []windows.Handle{p.childR, p.childW, p.childFilesR, p.childFilesW}
}

func (p *workerPipes) closeChild() {
	for _, h := range p.childHandles() {
		windows.CloseHandle(h)
	}
}

// serve answers the worker until its pipe ends (the worker died or was ended).
func (p *workerPipes) serve(sc ServiceConfig, sid uint32, w *os.File, logf func(string, ...any)) {
	r := os.NewFile(uintptr(p.oursR), "worker-out")
	defer r.Close()
	defer w.Close()
	pl := &platform{sid: sid, logf: logf}
	srv := &svcpipe.Server{P: pl, GrantPub: sc.GrantPub, Device: sc.Device, Skew: sc.Skew, Product: sc.Product, Logf: logf}
	if hb := sc.health; hb != nil {
		srv.Health = func() (int, int, int) {
			q, hs := hb.Answer(time.Now())
			return q, hs, hb.HungInARow()
		}
		srv.Proved = hb.Proved
	}
	// The files gate, on its own pipe, reading the session THIS service
	// registered (never the worker's word for it).
	files := &xfer.Service{GrantPub: sc.GrantPub, Device: sc.Device, StartHelper: pl.StartFilesHelper, StartActor: pl.StartFilesActor, User: pl.FilesUser, Logf: logf,
		View: func() (xfer.SessionView, bool) {
			sess, link, rights, live, ok := srv.View()
			return xfer.SessionView{Session: sess, Link: link, Rights: rights, Live: live}, ok
		}}
	srv.OnSessionEnd = files.End // End(revoke): a revoke deletes the open part
	fr := os.NewFile(uintptr(p.filesR), "worker-files-out")
	fw := os.NewFile(uintptr(p.filesW), "worker-files-in")
	go func() {
		defer fr.Close()
		defer fw.Close()
		_ = files.Serve(fr, fw)
	}()
	err := srv.Serve(r, w)
	c := srv.Counts
	logf("service: worker pipe ended (%v); SAS sent %d, refused by policy %d, by rate %d, without right %d; helper starts %d, ended %d; notices failed %d",
		strings.TrimSpace(fmt.Sprint(err)), c.SASSent, c.SASRefusedPolicy, c.SASRefusedRate, c.SASRefusedRight, c.HelperStarts, c.HelperKilled, c.NoticeFailed)
}
