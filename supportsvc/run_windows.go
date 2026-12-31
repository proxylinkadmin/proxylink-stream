// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package supportsvc

import (
	"encoding/hex"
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
	"golang.org/x/sys/windows/svc"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/winsvc"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// RunService is the service's body, started by the service manager. onLog: called once with the opened
// service.log (the crash line is armed on it).
func RunService(onLog func(*Log)) error { return svc.Run(ServiceName, &handler{onLog: onLog}) }

// ActiveConsole is the Windows session that has the console now.
func ActiveConsole() uint32 { return windows.WTSGetActiveConsoleSessionId() }

type handler struct{ onLog func(*Log) }

// What Windows says of its power (winuser.h). The rest, such as a battery that runs low, is not about sleep. Not here:
// 7, which comes later than 0x12, when somebody touches a PC that woke by itself.
const (
	pbtSuspend         = 4
	pbtResumeCritical  = 6
	pbtResumeAutomatic = 0x12
)

func sleepsOrWoke(event uint32) bool {
	return event == pbtSuspend || event == pbtResumeCritical || event == pbtResumeAutomatic
}

// Execute: Windows' own notification of a changed console (AcceptSessionChange) wakes the service's
// loop at once; the loop looks by itself every 250 ms as well.
func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	accepts := svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange | svc.AcceptPowerEvent
	st <- svc.Status{State: svc.Running, Accepts: accepts}
	name := ownName(args)
	if name == "" {
		debugSay(fmt.Sprintf("support: refused: started as %q, which is no name of ours", args))
		return true, ExitRefused
	}
	stop, moved, code := make(chan struct{}), make(chan struct{}, 1), make(chan uint32, 1)
	power := make(chan struct{}, 1)
	go func() { code <- Run(&windowsHost{name: name, onLog: h.onLog, power: power}, stop, moved) }()
	stopping := false
	for {
		select {
		case c := <-code:
			st <- svc.Status{State: svc.StopPending}
			return true, c // true: a code of our own list, read as the service-specific exit code
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.SessionChange:
				select {
				case moved <- struct{}{}:
				default: // one is waiting: it looks at what is true then
				}
			case svc.PowerEvent:
				if sleepsOrWoke(c.EventType) {
					select {
					case power <- struct{}{}:
					default: // one is waiting
					}
				}
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					st <- svc.Status{State: svc.StopPending}
					close(stop)
				}
			}
		}
	}
}

type windowsHost struct {
	name  string // of this service, one of ServiceNames
	onLog func(*Log)
	power chan struct{}
	log   *Log
	host  *winsvc.SupportHost
}

var procInterruptTime = windows.NewLazySystemDLL("kernelbase.dll").NewProc("QueryInterruptTime")

// Now: interrupt time counts the time the PC was asleep and no clock setting changes it. Where Windows
// does not have the call, the tick count since the start of Windows, which counts sleep too.
func (*windowsHost) Now() (time.Time, time.Duration) {
	if procInterruptTime.Find() == nil {
		var t uint64 // in 100 ns
		procInterruptTime.Call(uintptr(unsafe.Pointer(&t)))
		return time.Now(), time.Duration(t) * 100
	}
	return time.Now(), windows.DurationSinceBoot()
}

var procUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// Slept: the clock that counts sleep less the one that does not. The second is read first, so the difference is never negative.
func (h *windowsHost) Slept() time.Duration {
	awake, ok := awakeTime()
	if !ok {
		return 0
	}
	_, all := h.Now()
	return max(all-awake, 0)
}

func awakeTime() (time.Duration, bool) {
	var t uint64 // in 100 ns
	ok, _, _ := procUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&t)))
	return time.Duration(t) * 100, ok != 0
}

func (h *windowsHost) Power() <-chan struct{} { return h.power }

func (*windowsHost) ReadConfig() ([]byte, error) { return readOwn(ConfigName) }

func (*windowsHost) ReadGuard() ([]byte, error) { return readOwn(GuardName) }

// ConfigThere: the tool writes the file in one go and lets nobody else open it meanwhile.
func (*windowsHost) ConfigThere() bool {
	f, err := os.Open(filepath.Join(Folder, ConfigName))
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// readOwn opens a file of the tool's strictly: this program runs from the one folder, that folder and the one
// above it are no links and belong to administrators, and the file is a plain file with one name, of an
// administrator, no larger than the limit. All of the file is asked through the one handle it is read
// from.
func readOwn(name string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Clean(exe), filepath.Join(Folder, ExeName)) {
		return nil, fmt.Errorf("this program does not run from %s", Folder)
	}
	for _, d := range []string{filepath.Dir(Folder), Folder} {
		if err := devkey.Ours(d); err != nil {
			return nil, err
		}
	}
	p, err := windows.UTF16PtrFromString(filepath.Join(Folder, name))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	f := os.NewFile(uintptr(h), name)
	defer f.Close()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || fi.NumberOfLinks != 1 {
		return nil, fmt.Errorf("%s: not a plain file with one name", name)
	}
	if fi.FileSizeHigh != 0 || fi.FileSizeLow > MaxConfig {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, MaxConfig)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	if !o.IsWellKnown(windows.WinLocalSystemSid) && !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil, fmt.Errorf("%s: its owner is neither SYSTEM nor Administrators", name)
	}
	return io.ReadAll(io.LimitReader(f, MaxConfig+1))
}

// parent is the tool's process through one handle, opened once. As long as the handle is open Windows
// gives its number to no other process, so what is asked by the number is about the same one.
type parent struct {
	pid  uint32
	h    windows.Handle
	once sync.Once
	done chan struct{}
}

func (*windowsHost) OpenParent(pid uint32) (Parent, error) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) { // no process has this number
		return nil, ErrToolGone
	}
	if err != nil {
		return nil, fmt.Errorf("parent: %w", err)
	}
	return &parent{pid: pid, h: h, done: make(chan struct{})}, nil
}

func (p *parent) Facts() (f Facts, err error) {
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(p.h, &created, &exit, &kernel, &user); err != nil {
		return f, fmt.Errorf("parent: times: %w", err)
	}
	f.Created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p.h, 0, &buf[0], &n); err != nil {
		return f, fmt.Errorf("parent: image: %w", err)
	}
	f.Image = windows.UTF16ToString(buf[:n])
	if err := windows.ProcessIdToSessionId(p.pid, &f.Session); err != nil {
		return f, fmt.Errorf("parent: session: %w", err)
	}
	return f, nil
}

// Gone: ended, or no longer to be asked.
func (p *parent) Gone() bool {
	ev, err := windows.WaitForSingleObject(p.h, 0)
	return err != nil || ev != uint32(windows.WAIT_TIMEOUT)
}

func (p *parent) Done() <-chan struct{} {
	p.once.Do(func() {
		go func() {
			_, _ = windows.WaitForSingleObject(p.h, windows.INFINITE)
			close(p.done)
		}()
	})
	return p.done
}

// Close: nothing. It is called when the service ends, a wait may still hang on the handle, and Windows
// closes it with the process.
func (p *parent) Close() {}

func (*windowsHost) Say(line string) { debugSay(line) }

func (h *windowsHost) OpenLog() func(string, ...any) {
	if h.log != nil {
		return h.log.Printf
	}
	l := OpenLog(ServiceLog)
	h.log = l
	if h.onLog != nil {
		h.onLog(l)
	}
	if h.name != ServiceName {
		l.Printf("support: this service is %s: Windows was still deleting the entry of an earlier session", h.name)
	}
	return l.Printf
}

// pubSDDL: owner SYSTEM, said outright. What SYSTEM makes would else belong to Administrators, and the
// tool takes only a file of SYSTEM.
const pubSDDL = "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"

// WritePub writes pub.bin under another name first and then gives it its own, which fails when there is
// one already. So the tool sees all 53 bytes or no file.
func (*windowsHost) WritePub(b []byte) error {
	to, err := windows.UTF16PtrFromString(filepath.Join(Folder, PubName))
	if err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(filepath.Join(Folder, PubName+".new"))
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(pubSDDL)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateFile(from, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), PubName)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}

func (*windowsHost) Console() uint32 { return ActiveConsole() }

func (*windowsHost) SignIn(session uint32) (who capture.SignIn, active bool, seat capture.Seat) {
	return capture.SessionSignIn(session)
}

func (*windowsHost) SignInGone(session uint32, who capture.SignIn) (gone, ok bool) {
	return capture.SignInGone(session, who)
}

func (*windowsHost) Account(session uint32) (string, error) { return winsvc.Account(session) }

func (*windowsHost) SignedOut(token [16]byte) bool {
	raw, err := readOwn(SignedOutName)
	return err == nil && string(raw) == hex.EncodeToString(token[:])
}

func (h *windowsHost) support(logf func(string, ...any)) (*winsvc.SupportHost, error) {
	if h.host == nil {
		s, err := winsvc.NewSupportHost(logf)
		if err != nil {
			return nil, err
		}
		h.host = s
	}
	return h.host, nil
}

func (h *windowsHost) Platform(session uint32, pin svcpipe.Pin, lang string, personEnd, noticeLost func(), logf func(string, ...any)) svcpipe.Platform {
	s, err := h.support(logf)
	if err != nil {
		s = &winsvc.SupportHost{Logf: logf} // StartWorker, which comes next, says the same error
	}
	return s.Platform(session, pin, lang, personEnd, noticeLost)
}

func (h *windowsHost) Gone(most time.Duration) bool { return h.host == nil || h.host.Gone(most) }

func (h *windowsHost) Files(session uint32, wide bool, logf func(string, ...any)) (Files, error) {
	s, err := h.support(logf)
	if err != nil {
		return nil, err
	}
	return s.Files(session, wide), nil
}

func (h *windowsHost) Clipboard(session uint32, logf func(string, ...any)) error {
	s, err := h.support(logf)
	if err != nil {
		return err
	}
	return s.Clipboard(session)
}

func (*windowsHost) SessionLock(session uint32) string { return capture.SessionLock(session) }

func (h *windowsHost) LetGo(session uint32, logf func(string, ...any)) (int, error) {
	s, err := h.support(logf)
	if err != nil {
		return 0, err
	}
	return s.LetGo(session, letGoLimit)
}

func (h *windowsHost) StartWorker(session uint32, srv *svcpipe.Server, files *xfer.Service, logf func(string, ...any)) (Worker, error) {
	s, err := h.support(logf)
	if err != nil {
		return nil, err
	}
	w, err := s.StartWorker(session, srv, files)
	if err != nil {
		return nil, err // never a typed nil in the interface
	}
	return w, nil
}
