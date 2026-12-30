// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

// Package winsvc is the streamer's Windows service. The service runs as
// LocalSystem in session 0, where Desktop Duplication cannot see a screen.
// So it does one thing: it keeps ONE worker, a copy of its own
// exe started with its own SYSTEM token moved to the console session, alive
// in a job object that kills the worker when the service ends.
// The worker holds the control connection and does the capture. When the
// console session changes (sign-out, fast user switch, RDP) the worker is
// told to go, ended, and started again in the new one (loop.go).
//
// Every worker gets a job of its OWN, closed when that worker ends. "All
// processes within a job must run within the same session as the job"
// (AssignProcessToJobObject): one job for the service's whole life took the
// first worker and refused every worker of another session, for ever, with
// "Access is denied". A worker never runs without its job: only the job ends
// it, and what it started, when the service is killed or crashes.
//
// Behaviour as documented by Microsoft for CreateProcessAsUser and job
// objects; the pattern is the one Chromium remoting (BSD) describes. No GPL
// source was read.
package winsvc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winproc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

const Name = "ProxyLinkStream"

func IsService() bool { ok, _ := svc.IsWindowsService(); return ok }

// Install copies the exe into Program Files (only administrators may write
// there: a SYSTEM service must never run a file a user can replace), creates
// the service as LocalSystem, automatic, and starts it.
func Install(src string, args []string) (string, error) {
	// One level, in Program Files (which exists): never MkdirAll a path a
	// user could have prepared, and never inside the agent's root.
	// Born with its own protected ACL, owner Administrators, in a
	// parent proved closed; an existing one is refused unless ours.
	if err := devkey.PrepareRoot(); err != nil {
		return "", err
	}
	dst := filepath.Join(InstallDir, ExeName)
	if err := copyFile(src, dst); err != nil {
		return "", err
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return "", errors.New("winsvc: the service exists already; uninstall first")
	}
	s, err := m.CreateService(Name, dst, mgr.Config{
		DisplayName: "ProxyLink screen stream (test protocol)",
		Description: "ProxyLink's screen stream, test protocol. View only. Dials out to ProxyLink's server over the WireGuard tunnel; listens on nothing.",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return "", err
	}
	defer s.Close()
	return dst, s.Start()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Uninstall: stop and delete the service, wait for its worker to
// be gone, remove the install folder and the store, then READ BACK what is
// left. Files still held open are handed to Windows to delete at the next
// restart and said so. The caller prints Verdict(checks).
func Uninstall(store string) ([]Check, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	if err := RefuseRunFrom(exe); err != nil {
		return nil, err
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		if st, err := s.Control(svc.Stop); err == nil {
			for i := 0; i < 50 && st.State != svc.Stopped; i++ {
				time.Sleep(200 * time.Millisecond)
				if st, err = s.Query(); err != nil {
					break
				}
			}
		}
		err = s.Delete()
		s.Close()
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return nil, fmt.Errorf("delete the service: %w", err)
		}
	}
	// The service closed the worker's job object, which kills the worker; wait until no
	// process runs from the install folder (up to 15 s) before deleting it.
	for i := 0; i < 60 && len(ourProcesses(InstallDir)) > 0; i++ {
		time.Sleep(250 * time.Millisecond)
	}
	pasted := UninstallPastes()
	var reboot []string
	dirs := []string{InstallDir, store}
	// The store of earlier versions, only when provably ours (not a
	// link, owner SYSTEM or Administrators, the same for its parent): a
	// RemoveAll never walks into a folder a user made.
	legacy := legacyState()
	if legacy == "" {
		dirs = append(dirs, devkey.LegacyDir)
	}
	for _, dir := range dirs {
		for i := 0; i < 20; i++ {
			if err = os.RemoveAll(dir); err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			reboot = append(reboot, deleteAtRestart(dir)...)
		}
	}
	// C:\ProgramData\ProxyLink only when empty and ours: it may be the agent's.
	if legacy == "" {
		if devkey.Ours(filepath.Dir(devkey.LegacyDir)) == nil {
			_ = os.Remove(filepath.Dir(devkey.LegacyDir))
		}
	}
	return append(readBack(m, store, reboot, legacy), pasted...), nil
}

// legacyState: "" when the legacy store may be removed (absent counts: the
// RemoveAll of an absent folder does nothing), else why it is left.
func legacyState() string {
	if _, err := os.Lstat(devkey.LegacyDir); err != nil {
		return ""
	}
	if err := devkey.Ours(filepath.Dir(devkey.LegacyDir)); err != nil {
		return "present: not removed, its parent is not provably ours (" + err.Error() + "); remove it by hand"
	}
	if err := devkey.Ours(devkey.LegacyDir); err != nil {
		return "present: not removed, not provably ours (" + err.Error() + "); remove it by hand"
	}
	return ""
}

// deleteAtRestart asks Windows to delete what is left of dir at the next
// restart (files first, then folders, deepest first). Returns what it asked for.
func deleteAtRestart(dir string) []string {
	var files, dirs []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.IsDir() {
			files = append(files, p)
		} else {
			dirs = append(dirs, p)
		}
		return nil
	})
	var asked []string
	for i := len(dirs) - 1; i >= 0; i-- {
		files = append(files, dirs[i])
	}
	for _, p := range files {
		pp, err := windows.UTF16PtrFromString(p)
		if err == nil && windows.MoveFileEx(pp, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT) == nil {
			asked = append(asked, p)
		}
	}
	return asked
}

// readBack: what is there now, never what we meant to do.
func readBack(m *mgr.Mgr, store string, reboot []string, legacy string) []Check {
	var cs []Check
	svcState := "absent"
	if s, err := m.OpenService(Name); err == nil {
		svcState = "still registered"
		if st, err := s.Query(); err == nil && st.State != svc.Stopped {
			svcState = fmt.Sprintf("still registered, state %d", st.State)
		}
		s.Close()
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		svcState = "unknown: " + err.Error()
	}
	cs = append(cs, Check{What: "service " + Name, State: svcState})
	pending := map[string]bool{}
	for _, p := range reboot {
		pending[winPath(p)] = true
	}
	for _, dir := range []string{InstallDir, store, devkey.LegacyDir, LegacyInstallDir} {
		c := Check{What: dir, State: "absent"}
		if _, err := os.Lstat(dir); err == nil {
			c.State = "present"
			c.Reboot = pending[winPath(dir)]
			if dir == LegacyInstallDir {
				c.State = "present: an older version's folder inside the agent's root; this uninstall does not touch it, remove it by hand"
			}
			if dir == devkey.LegacyDir && legacy != "" {
				c.State = legacy
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			c.State = "unknown: " + err.Error()
		}
		cs = append(cs, c)
	}
	var procs []string
	for _, p := range ourProcesses(InstallDir) {
		procs = append(procs, fmt.Sprintf("pid %d %s", p.pid, p.path))
	}
	pc := Check{What: "streamer.exe processes (this one excluded)", State: "absent"}
	if len(procs) > 0 {
		pc.State = strings.Join(procs, ", ")
	}
	return append(cs, pc)
}

// streamerProcesses: every process whose image is named streamer.exe.
func streamerProcesses() []proc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return []proc{{pid: noList, path: "the process list could not be read: " + err.Error()}}
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), ExeName) {
			continue
		}
		out = append(out, proc{pid: e.ProcessID, path: imagePath(e.ProcessID)})
	}
	return out
}

// ourProcesses: the streamer.exe processes that count as running from dir (the service and its worker), without this one.
func ourProcesses(dir string) []proc {
	return runningFrom(dir, streamerProcesses(), uint32(os.Getpid()))
}

func imagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// State: "running", "stopped", "absent", ...
func State() string {
	m, err := mgr.Connect()
	if err != nil {
		return "unknown: " + err.Error()
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return "absent"
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "unknown"
	}
	switch st.State {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	}
	return fmt.Sprintf("state %d", st.State)
}

// Run is the service's body when started by the service manager.
func Run(workerArgs []string, logf func(string, ...any), sc ServiceConfig) error {
	return svc.Run(Name, &handler{args: workerArgs, logf: logf, sc: sc})
}

// RunQuick is Run without the waits after many session changes (SessionPolicy.Hold), for a test
// program only: it counts what the service keeps after 60 of them.
func RunQuick(workerArgs []string, logf func(string, ...any), sc ServiceConfig) error {
	return svc.Run(Name, &handler{args: workerArgs, logf: logf, sc: sc, quick: true})
}

type handler struct {
	args  []string
	quick bool
	logf  func(string, ...any)
	sc    ServiceConfig
}

func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	// AcceptSessionChange: Windows says at once that the console changed; the tick finds it too.
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	h.logf("service: running; one worker in the console session at a time")
	if len(args) > 0 {
		go comeBack(args[0], h.logf) // beside the loop: nothing waits for the service manager
	}

	h.sc.health = &HealthBoard{}
	l := newServiceLoop(h, h.sc.health, h.logf)
	if h.quick {
		l.sess.Free = 1 << 30
	}
	h.sc.sweep = newSweeper(h.logf)
	l.pastes = h.sc.sweep
	defer l.stop()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if code := l.step(time.Now()); code != 0 {
			return true, code
		}
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending, WaitHint: uint32((xfer.FinishWait + 5*time.Second) / time.Millisecond)}
				l.stop()
				h.logf("service: stopped")
				return false, 0
			}
		case <-tick.C:
		}
	}
}

func (h *handler) Console() uint32 { return windows.WTSGetActiveConsoleSessionId() }

func (h *handler) Start(sid uint32) (loopWorker, error) {
	w, err := startWorker(sid, h.args, h.sc, h.logf)
	if err != nil {
		return nil, err // never a typed nil in the interface
	}
	return w, nil
}

type worker struct {
	proc windows.Handle
	job  windows.Handle // its own; closing it ends what is still in it
	pid  uint32
	sid  uint32
	tell *os.File // our end of its pipe (startWorker; nil for a support worker)
}

// startWorker: the worker also gets its two pipe ends to the service
// (notice, Ctrl+Alt+Del, clipboard), through the handle list only.
func startWorker(sid uint32, args []string, sc ServiceConfig, logf func(string, ...any)) (*worker, error) {
	p, err := newWorkerPipes()
	if err != nil {
		return nil, fmt.Errorf("pipes: %w", err)
	}
	w, err := startWorkerWith(sid, append(append([]string{}, args...), p.args()...), p.childHandles(), logf)
	p.closeChild()
	if err != nil {
		windows.CloseHandle(p.oursR)
		windows.CloseHandle(p.oursW)
		windows.CloseHandle(p.filesR)
		windows.CloseHandle(p.filesW)
		return nil, err
	}
	w.tell = os.NewFile(uintptr(p.oursW), "worker-in")
	go p.serve(sc, sid, w.tell, logf)
	return w, nil
}

func (w *worker) Session() uint32 { return w.sid }
func (w *worker) Pid() uint32     { return w.pid }

func (w *worker) Exited() (uint32, bool) {
	if ev, err := windows.WaitForSingleObject(w.proc, 0); err == nil && ev != windows.WAIT_OBJECT_0 {
		return 0, false
	}
	var code uint32
	_ = windows.GetExitCodeProcess(w.proc, &code)
	return code, true
}

// Leave: on a goroutine of its own, because a pipe nobody reads blocks its writer. It ends with the
// worker at the latest: serve closes the file then.
func (w *worker) Leave() {
	if w.tell != nil {
		go func() { _ = svcpipe.WriteFrame(w.tell, svcpipe.TLeave, nil) }()
	}
}

func (w *worker) End() {
	_ = windows.TerminateProcess(w.proc, 0) // it may have ended already
	windows.CloseHandle(w.proc)
	windows.CloseHandle(w.job)
}

func killOnCloseJob() (windows.Handle, error) { return winproc.KillOnCloseJob(false) }

// startWorkerWith: our own token, duplicated, moved to the console session,
// every privilege but WorkerKeep deleted; the
// same exe with the worker arguments, on winsta0\default, no window; put in
// a NEW job before it runs a single instruction (created suspended).
func startWorkerWith(sid uint32, args []string, handles []windows.Handle, logf func(string, ...any)) (*worker, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &tok); err != nil {
		return nil, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer tok.Close()
	var dup windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		return nil, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer dup.Close()
	if err := windows.SetTokenInformation(dup, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4); err != nil {
		return nil, fmt.Errorf("SetTokenInformation(session %d): %w", sid, err)
	}
	// Every privilege but WorkerKeep DELETED, read back;
	// no worker when that fails (privs.go). The session was set on dup above
	// (that needs SeTcb, which the service holds and the worker does not);
	// the restricted token is checked to carry it.
	rt, err := restrictedWorkerToken(dup)
	if err != nil {
		return nil, fmt.Errorf("restricted token: %w", err)
	}
	defer rt.Close()
	var got, n uint32
	if err := windows.GetTokenInformation(rt, windows.TokenSessionId, (*byte)(unsafe.Pointer(&got)), 4, &n); err != nil || got != sid {
		if err := windows.SetTokenInformation(rt, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4); err != nil {
			return nil, fmt.Errorf("SetTokenInformation(session %d) on the restricted token: %w", sid, err)
		}
	}
	job, err := killOnCloseJob()
	if err != nil {
		return nil, fmt.Errorf("job object: %w", err)
	}
	sp, err := spawn(rt, job, args, 0, 0, handles, nil, true, logf)
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	return &worker{proc: sp.proc, job: job, pid: sp.pid, sid: sid}, nil
}

// InstallInPlace (the product's install job, StreamInstallPs): the job has already made the
// locked folder, checked the bytes and RENAMED them to InstallDir\streamer.exe; the service is
// created on the path this process was started from and NOTHING is copied (copyFile onto itself
// would truncate the running exe). Any other path is refused: the service must run the checked file.
func InstallInPlace(src string, args []string) (string, error) {
	want := filepath.Join(InstallDir, ExeName)
	if !strings.EqualFold(filepath.Clean(src), filepath.Clean(want)) {
		return "", fmt.Errorf("winsvc: the product install runs only as %s (this is %s)", want, src)
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return "", errors.New("winsvc: the service exists already; uninstall first")
	}
	s, err := m.CreateService(Name, want, mgr.Config{
		DisplayName: "ProxyLink screen stream",
		Description: "ProxyLink's screen stream. Dials out to ProxyLink's server over the WireGuard tunnel; listens on nothing.",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return "", err
	}
	defer s.Close()
	return want, s.Start()
}

// comeBack: the service sets its own recovery at each start, so a PC that was installed before this has it after its
// update (recover.go).
func comeBack(name string, logf func(string, ...any)) {
	m, err := mgr.Connect()
	if err == nil {
		defer m.Disconnect()
		var s *mgr.Service
		if s, err = m.OpenService(name); err == nil {
			defer s.Close()
			err = setRecovery(winService{s})
		}
	}
	if err != nil {
		logf("service: Windows will not start it again after a crash: %v", err)
	}
}

type winService struct{ *mgr.Service }

func (s winService) Restarts() (after []time.Duration, reset uint32, onStops bool, err error) {
	as, err := s.RecoveryActions()
	if err != nil {
		return nil, 0, false, err
	}
	for _, a := range as {
		if a.Type != mgr.ServiceRestart {
			return nil, 0, false, nil // something else: set again
		}
		after = append(after, a.Delay)
	}
	if reset, err = s.ResetPeriod(); err == nil {
		onStops, err = s.RecoveryActionsOnNonCrashFailures()
	}
	return after, reset, onStops, err
}

func (s winService) SetRestarts(after []time.Duration, reset uint32) error {
	var as []mgr.RecoveryAction
	for _, d := range after {
		as = append(as, mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d})
	}
	return s.SetRecoveryActions(as, reset)
}
