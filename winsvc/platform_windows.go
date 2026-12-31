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
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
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
	// sweep: what is left of a paste, over every worker; set by Execute.
	sweep *xfer.Sweeper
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
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if spawnInstalled {
		exe = filepath.Join(InstallDir, ExeName)
	}
	dir := filepath.Dir(exe) // the install folder (admins only), never the user's profile
	if spawnDir != "" {
		dir = spawnDir
	}
	sp, err := winproc.Start(winproc.Opts{Token: tok, Job: job, Exe: exe, Args: args,
		Dir:     dir,
		Desktop: `winsta0\default`, Stdin: stdin, Stdout: stdout, Extra: extra, Env: env, NoWindow: noWindow,
		LeaveOuterJob: true, Logf: logf})
	if err != nil {
		return nil, err
	}
	return &spawned{proc: sp.Proc, pid: sp.Pid}, nil
}

// spawnHelper: a helper with its two pipe ends. It is ended through its job, so the handle of the process
// itself is closed at once: the service would else keep one for every helper it ever started.
func (p *platform) spawnHelper(tok windows.Token, job windows.Handle, args []string, stdin, stdout windows.Handle, env *uint16) error {
	sp, err := spawn(tok, job, args, stdin, stdout, nil, env, true, p.logf)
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
// holds SeTcbPrivilege as LocalSystem). Never the linked (elevated) token.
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
	sid  uint32
	logf func(string, ...any)
	// showing: one change of the notice at a time (a clipboard request nudges beside the others)
	showing sync.Mutex
	mu      sync.Mutex
	notice  windows.Handle // the notice's job
	args    []string       // its process's arguments, for NudgeNotice
	gen     uint64         // which notice is the current one
	closed  bool           // the current notice ended on the PC (not by us)
	// The files and the clipboard of a support session only (supportfiles_windows.go), nil on a managed PC. started gets
	// the process handle spawnHelper would close, and closes it; job is the caller's.
	asPerson func(windows.Token) (windows.Token, error)
	started  func(proc, job windows.Handle)
}

func (p *platform) ShowNotice(en, el, mark string) (string, error) {
	p.showing.Lock()
	defer p.showing.Unlock()
	return p.showNotice([]string{en, el, mark})
}

// showNotice: with showing held.
func (p *platform) showNotice(args []string) (string, error) {
	p.endNotice()
	job, proc, err := p.startNotice(args, 0)
	if errors.Is(err, svcpipe.ErrNoUser) {
		return "no_user", nil
	}
	if err != nil {
		return "", err
	}
	p.stands(job, proc, args)
	return "shown", nil
}

// ChangeNotice (svcpipe.ManyPeople): the new notice stands on the screen before the old one is ended;
// when it does not, the old one is left as it is.
func (p *platform) ChangeNotice(n svcpipe.Notice) (string, error) {
	p.showing.Lock()
	defer p.showing.Unlock()
	p.mu.Lock()
	closed := p.notice != 0 && p.closed
	p.mu.Unlock()
	if closed && n.Left {
		return "closed", nil
	}
	ms := func(d time.Duration) string { return fmt.Sprint(d.Milliseconds()) }
	return p.changeNotice([]string{n.EN, n.EL, n.MarkEN, n.MarkEL, ms(n.Open), ms(n.Again)})
}

// changeNotice: with showing held.
func (p *platform) changeNotice(args []string) (string, error) {
	p.mu.Lock()
	old := p.notice
	p.mu.Unlock()
	err := swapNotice(func() (stays func() error, drop, stand func(), err error) {
		// the one thing it can tell: that its window stands
		shown, err := windows.CreateEvent(&windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}, 1, 0, nil)
		if err != nil {
			return nil, nil, nil, err
		}
		job, proc, err := p.startNotice(args, shown)
		if err != nil {
			windows.CloseHandle(shown)
			return nil, nil, nil, err
		}
		stays = func() error {
			defer windows.CloseHandle(shown)
			first, _ := windows.WaitForMultipleObjects([]windows.Handle{shown, proc}, false, noticeShown)
			return stood(first)
		}
		drop = func() { windows.CloseHandle(proc); windows.CloseHandle(job) }
		return stays, drop, func() { p.stands(job, proc, args) }, nil
	}, func() {
		if old != 0 {
			windows.CloseHandle(old)
		}
	})
	if errors.Is(err, svcpipe.ErrNoUser) {
		p.endNotice()
		return "no_user", nil
	}
	if err != nil {
		return "", err
	}
	return "shown", nil
}

// startNotice: a notice process with the signed-in user's token, in a job of its own. shown: the event it sets once
// its window stands (for several people), 0 = none.
func (p *platform) startNotice(args []string, shown windows.Handle) (job, proc windows.Handle, err error) {
	tok, env, err := userToken(p.sid)
	if err != nil {
		return 0, 0, err
	}
	defer tok.Close()
	if job, err = killOnCloseJob(); err != nil {
		return 0, 0, err
	}
	var sp *spawned
	if len(args) == 6 { // several people: both languages' text and mark, how long it is open and opens again
		sp, err = spawn(tok, job, []string{"notice", args[0], args[1], args[2], args[3], args[4], args[5], fmt.Sprint(uintptr(shown))}, 0, 0, []windows.Handle{shown}, env, false, p.logf)
	} else {
		sp, err = spawn(tok, job, []string{"notice", args[0], args[1], args[2]}, 0, 0, nil, env, false, p.logf)
	}
	if err != nil {
		windows.CloseHandle(job)
		return 0, 0, err
	}
	return job, sp.proc, nil
}

// stands: this notice is the current one now.
func (p *platform) stands(job, proc windows.Handle, args []string) {
	p.mu.Lock()
	p.notice = job
	p.args = args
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
	}(proc)
}

// NudgeNotice: the same notice again, as a new process, which opens for
// notice.UnfoldFor. Only while the current one is still running. For several people it takes the old
// one's place as in ChangeNotice: when it cannot be shown, the old one still names everybody.
func (p *platform) NudgeNotice() {
	p.showing.Lock()
	defer p.showing.Unlock()
	p.mu.Lock()
	ok := p.notice != 0 && !p.closed
	a := p.args
	p.mu.Unlock()
	if !ok {
		return
	}
	show := p.showNotice
	if len(a) == 6 {
		a = append([]string{}, a...)
		a[4] = a[5] // for several people: open, as after a click
		show = p.changeNotice
	}
	if _, err := show(a); err != nil {
		p.logf("service: notice (again): %v", err)
	}
}

func (p *platform) EndNotice() {
	p.showing.Lock()
	defer p.showing.Unlock()
	p.endNotice()
}

func (p *platform) endNotice() {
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

// newSweeper: each look starts the files helper as a worker's files gate does.
func newSweeper(logf func(string, ...any)) *xfer.Sweeper {
	at := func(sid uint32) *platform { return &platform{sid: sid, logf: logf} }
	return &xfer.Sweeper{Logf: logf, Signed: signedSessions, User: func(sid uint32) (string, error) { return at(sid).FilesUser() },
		Start: func(sid uint32) (io.ReadCloser, io.WriteCloser, func(), error) { return at(sid).StartFilesHelper() }}
}

// signedSessions: the Windows sessions of this PC, also the disconnected ones. Whether somebody is signed in to one is
// FilesUser's to say.
func signedSessions() (sids []uint32) {
	var first *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &first, &n) != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(first)))
	for _, s := range unsafe.Slice(first, n) {
		if s.SessionID != 0 { // the services' own
			sids = append(sids, s.SessionID)
		}
	}
	return sids
}

// spawnInstalled: spawn starts the installed streamer.exe and not this copy of it. Only for UninstallPastes. The install
// folder is closed to everybody but administrators, so it is a program of ours like this one.
var spawnInstalled bool

const (
	leftWait = 5 * time.Second  // for a program that still has a pasted file open
	leftMost = 20 * time.Second // for all profiles: the uninstall job has a limit of its own
)

// UninstallPastes: the service is gone, and nothing of ours comes back: what was pasted goes now, for EVERY user of this PC.
// First as each user who is signed in, which alone reaches their clipboard; then as SYSTEM through every profile
// (xfer.EraseLeft), for those who are away and where a helper could not start. Before the install folder is deleted, and from the installed exe: the
// product runs the uninstall from a copy that only administrators may read. On a Windows 11 with UAC on a helper started
// from such a copy too, but no rule of Windows' that we know promises it, and the installed one every user may run.
func UninstallPastes() []Check {
	if dir, err := windows.GetSystemDirectory(); err == nil {
		spawnDir = dir // the uninstaller's own folder may be closed to the user
	}
	spawnInstalled = installedOurs()
	defer func() { spawnInstalled = false }()
	s := newSweeper(func(string, ...any) {})
	s.Know(windows.WTSGetActiveConsoleSessionId())
	clips := s.FinishEach(xfer.FinishWait)

	profiles, listErr := profileFolders()
	return pastesChecks(eraseAll(profiles, leftWait, leftMost, func(p string) xfer.Left { return xfer.EraseLeft(xfer.WinFS{}, p) }), listErr, clips)
}

// installedOurs: the installed program is there, in a folder that only administrators can have made or changed.
func installedOurs() bool {
	st, err := os.Lstat(filepath.Join(InstallDir, ExeName))
	return err == nil && st.Mode().IsRegular() && devkey.Ours(InstallDir) == nil
}

// profileFolders: where Windows keeps whose profile is where. Only an administrator may change the list.
func profileFolders() (dirs []string, err error) {
	const key = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer list.Close()
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	for _, sid := range sids {
		k, e := registry.OpenKey(list, sid, registry.QUERY_VALUE)
		if errors.Is(e, registry.ErrNotExist) {
			continue // removed since
		}
		if e != nil {
			err = e
			continue
		}
		p, _, e := k.GetStringValue("ProfileImagePath")
		k.Close()
		if errors.Is(e, registry.ErrNotExist) {
			continue // no folder yet
		}
		if e == nil {
			p, e = registry.ExpandString(p)
		}
		if e != nil {
			err = e
			continue
		}
		dirs = append(dirs, strings.TrimRight(p, `\`))
	}
	return dirs, err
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
	files.OnDown = srv.FileLeaves
	files.OnCopied = srv.CopyLeaves
	files.Sweep = sc.sweep
	wirePaste(srv, files)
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
