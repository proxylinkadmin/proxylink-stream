// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package xfer

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
	"github.com/proxylinkadmin/proxylink-stream/winproc"
)

// The Recycle Bin, taken from a trial
// program on Windows 11 with what
// only a trial needs left out.

// ---- the holder's side ---------------------------------------------------------

// Recycle runs `streamer.exe files-recycle <item> <mark>` in this process's own job,
// looks every windowEvery whether it shows a window (Windows asks somebody), and ends
// it then or when limit has passed. It returns when that process has really ended:
// only then does our handle's answer hold.
func (WinFS) Recycle(item, mark string, limit time.Duration) (end CallerEnd) {
	p, err := winproc.StartOwn(RecycleVerb, item, mark)
	if err != nil {
		return CallerEnd{Gone: true, Killed: true} // nothing ran: the handle says "still there", and that is helper_failed
	}
	defer windows.CloseHandle(p.Proc)
	ended := func(ms uint32) bool {
		s, err := windows.WaitForSingleObject(p.Proc, ms)
		return err == nil && s == windows.WAIT_OBJECT_0
	}
	for began := time.Now(); ; {
		if ended(uint32(windowEvery / time.Millisecond)) {
			end.Gone = windows.GetExitCodeProcess(p.Proc, &end.Code) == nil
			return end
		}
		if showsWindow(p.Pid) {
			end.Asked = true
		}
		if end.Asked || time.Since(began) >= limit {
			break
		}
	}
	end.Killed = true
	windows.TerminateProcess(p.Proc, 1)
	end.Gone = ended(4000)
	return end
}

// showsWindow: the process has a visible window that is not a console's.
func showsWindow(process uint32) bool {
	winMu.Lock()
	defer winMu.Unlock()
	winSeen = winSeen[:0]
	windows.EnumWindows(enumTop(), nil)
	for _, h := range winSeen {
		var pid uint32
		windows.GetWindowThreadProcessId(h, &pid)
		if pid != process || !windows.IsWindowVisible(h) {
			continue
		}
		b := make([]uint16, 256)
		windows.GetClassName(h, &b[0], int32(len(b)))
		if c := windows.UTF16ToString(b); c != "ConsoleWindowClass" && c != "PseudoConsoleWindow" {
			return true
		}
	}
	return false
}

var (
	winMu   sync.Mutex
	winSeen []windows.HWND
	enumTop = sync.OnceValue(func() uintptr {
		return windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
			winSeen = append(winSeen, h)
			return 1
		})
	})
)

// Bin: the three questions and the numbers, READ from this user's
// registry and never written. A value that is there and cannot be read is an
// error, so the item is not deleted.
func (WinFS) Bin(item string) (b BinState, err error) {
	p, err := windows.UTF16PtrFromString(item)
	if err != nil {
		return b, err
	}
	buf := make([]uint16, len(item)+windows.MAX_PATH)
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return b, err
	}
	b.Root = windows.UTF16ToString(buf)
	root := &buf[0]
	if b.Fixed = windows.GetDriveType(root) == windows.DRIVE_FIXED; !b.Fixed {
		return b, nil
	}
	for _, k := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		const policies = `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
		off, _, err := regNumber(k, policies, "NoRecycleFiles")
		if err != nil {
			return b, err
		}
		b.Off = b.Off || off != 0
		// a policy that caps the bin in percent: our sum would not be Windows'
		if _, has, err := regNumber(k, policies, "RecycleBinSize"); err != nil || has {
			return b, errors.Join(err, errors.New("the bin's size is set by a policy"))
		}
	}
	var name [64]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &name[0], uint32(len(name))); err != nil {
		return b, err
	}
	s := windows.UTF16ToString(name[:]) // \\?\Volume{...}\
	i, j := strings.IndexByte(s, '{'), strings.IndexByte(s, '}')
	if i < 0 || j < i {
		return b, errors.New("a volume without a name")
	}
	key := `Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\` + s[i:j+1]
	nuke, _, err := regNumber(registry.CURRENT_USER, key, "NukeOnDelete")
	if err != nil {
		return b, err
	}
	b.Off = b.Off || nuke != 0
	if b.MaxMB, b.HasMax, err = regNumber(registry.CURRENT_USER, key, "MaxCapacity"); err != nil {
		return b, err
	}
	if b.Folders, err = binFolders(); err != nil {
		return b, err
	}
	return b, windows.GetDiskFreeSpaceEx(root, nil, &b.Total, nil)
}

// binFolders: the bin's settings for single known folders. That Windows
// keeps them here is from memory; where the key is missing there are none.
func binFolders() (out []BinFolder, err error) {
	const key = `Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\KnownFolder`
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		off, _, err := regNumber(registry.CURRENT_USER, key+`\`+n, "NukeOnDelete")
		if err != nil {
			return nil, err
		}
		f := BinFolder{Off: off != 0}
		if f.MaxMB, f.HasMax, err = regNumber(registry.CURRENT_USER, key+`\`+n, "MaxCapacity"); err != nil {
			return nil, err
		}
		if id, err := windows.GUIDFromString(n); err == nil {
			if p, err := windows.KnownFolderPath((*windows.KNOWNFOLDERID)(&id), 0); err == nil {
				if d, err := (WinFS{}).OpenDir(p); err == nil {
					if p, err := d.FinalPath(); err == nil {
						f.Path = p
					}
					d.Close()
				}
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// regNumber: a number of the registry; has false: it is not there.
func regNumber(root registry.Key, key, name string) (v uint64, has bool, err error) {
	k, err := registry.OpenKey(root, key, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		v, _, err = k.GetIntegerValue(name)
	}
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	return v, err == nil, err
}

// ---- the caller: `streamer.exe files-recycle <item> <mark>` -----------------------

// recycleFlags, the one set our tests proved: SILENT, NOCONFIRMATION,
// NOCONFIRMMKDIR, NOERRORUI, NO_CONNECTED_ELEMENTS (never "page_files" with
// "page.htm"), WANTNUKEWARNING, RECYCLEONDELETE, EARLYFAILURE.
const recycleFlags = 0x00186614

// The build stops here if the names and the number ever differ.
var _ = [1]struct{}{}[recycleFlags^(winabi.FOF_SILENT|winabi.FOF_NOCONFIRMATION|winabi.FOF_NOCONFIRMMKDIR|winabi.FOF_NOERRORUI|
	winabi.FOF_NO_CONNECTED_ELEMENTS|winabi.FOF_WANTNUKEWARNING|winabi.FOFX_RECYCLEONDELETE|winabi.FOFX_EARLYFAILURE)]

var (
	ole32                           = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx              = ole32.NewProc("CoInitializeEx")
	procCoCreateInstance            = ole32.NewProc("CoCreateInstance")
	procSHCreateItemFromParsingName = windows.NewLazySystemDLL("shell32.dll").NewProc("SHCreateItemFromParsingName")
)

// shellPath: the path the shell itself has for the item; "" when it has none.
func shellPath(item *winabi.Obj) string {
	if item == nil {
		return ""
	}
	var p *uint16
	if hr := item.Call(winabi.IShellItem_GetDisplayName, winabi.SIGDN_FILESYSPATH, uintptr(unsafe.Pointer(&p))); int32(hr) < 0 || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

// leadsTo: the TEXT p, read by Windows as the shell reads it (nothing resolved
// before, no "\\?\"), leads to the item with this mark. Attributes only, a link not
// followed, nothing fetched, shared with everybody and closed at once.
func leadsTo(p, mark string) bool {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_OPEN_NO_RECALL, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	i, err := (&winItem{h: h}).Info()
	return err == nil && i.Mark() == mark
}

// RecycleCaller does the one call to the shell and nothing else. It proves
// nothing: its exit code is PerformOperations' HRESULT, or E_ABORT when our sink
// stopped it because the item would not go to the bin, or notReached (also when the
// sink found another item). Its parent looks for itself. The one thing it checks,
// last of all before the call, is that the shell means the item its parent holds:
// the shell's own path for it is the one given, and leads to the item with the
// given mark. Our sink looks at the second of these once more, right before the
// shell deletes.
func RecycleCaller(args []string) int {
	if len(args) != 2 || len(args[0]) < 4 || args[0][1:3] != `:\` {
		return notReached
	}
	if sid, err := (WinFS{}).OwnSID(); err != nil || serviceSIDs[sid] {
		return notReached // Windows would not do as asked
	}
	runtime.LockOSThread() // a single-threaded apartment, as the shell asks; the process ends with it
	failed := func(hr uintptr) bool { return int32(hr) < 0 }
	if hr, _, _ := procCoInitializeEx.Call(0, winabi.COINIT_APARTMENTTHREADED|winabi.COINIT_DISABLE_OLE1DDE); failed(hr) {
		return notReached
	}
	var op, item *winabi.Obj
	if hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&winabi.CLSID_FileOperation)), 0, winabi.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&winabi.IID_IFileOperation)), uintptr(unsafe.Pointer(&op))); failed(hr) || op == nil {
		return notReached
	}
	defer winabi.Release(&op)
	if failed(op.Call(winabi.IFileOperation_SetOperationFlags, uintptr(recycleFlags))) {
		return notReached
	}
	s := newSink()
	var cookie uint32
	if failed(op.Call(winabi.IFileOperation_Advise, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&cookie)))) {
		return notReached // never without the sink
	}
	p, err := windows.UTF16PtrFromString(args[0])
	if err != nil {
		return notReached
	}
	if hr, _, _ := procSHCreateItemFromParsingName.Call(uintptr(unsafe.Pointer(p)), 0,
		uintptr(unsafe.Pointer(&winabi.IID_IShellItem)), uintptr(unsafe.Pointer(&item))); failed(hr) || item == nil {
		return notReached
	}
	defer winabi.Release(&item)
	if failed(op.Call(winabi.IFileOperation_DeleteItem, uintptr(unsafe.Pointer(item)), 0)) { // queued; nothing is done yet
		return notReached
	}
	if at := shellPath(item); !strings.EqualFold(at, args[0]) || !leadsTo(at, args[1]) {
		return notReached
	}
	s.item, s.mark = args[0], args[1]
	hr := op.Call(winabi.IFileOperation_PerformOperations)
	op.Call(winabi.IFileOperation_Unadvise, uintptr(cookie))
	switch {
	case s.swapped:
		return notReached // not E_ABORT: that would say "nothing was done"
	case s.vetoed:
		hr = winabi.E_ABORT
	}
	return int(uint32(hr))
}

// sink is OUR IFileOperationProgressSink: Windows reads the first word as the
// pointer to the method table.
type sink struct {
	vtbl       *[winabi.IFileOperationProgressSink_ResumeTimer + 1]uintptr
	item, mark string // what RecycleCaller was given
	vetoed     bool   // it would not go to the bin
	swapped    bool   // the path leads to another item now, or to none
}

var (
	sinkVtbl [winabi.IFileOperationProgressSink_ResumeTimer + 1]uintptr
	theSink  = &sink{vtbl: &sinkVtbl} // kept alive here: Windows holds a pointer the collector does not see
)

// newSink fills the table. On amd64 the caller cleans the stack, so one method
// with no use for its arguments serves every slot nothing depends on.
func newSink() *sink {
	ok := windows.NewCallback(func(*sink) uintptr { return winabi.S_OK })
	for i := range sinkVtbl {
		sinkVtbl[i] = ok
	}
	one := windows.NewCallback(func(*sink) uintptr { return 1 })
	sinkVtbl[winabi.IUnknown_AddRef], sinkVtbl[winabi.IUnknown_Release] = one, one
	sinkVtbl[winabi.IUnknown_QueryInterface] = windows.NewCallback(func(this *sink, iid *winabi.GUID, out **sink) uintptr {
		if out == nil {
			return winabi.E_POINTER
		}
		if *iid == winabi.IID_IUnknown || *iid == winabi.IID_IFileOperationProgressSink {
			*out = this
			return winabi.S_OK
		}
		*out = nil
		return winabi.E_NOINTERFACE
	})
	// The veto: what would not go to the bin does not go. In our tests it
	// never fired, so nothing depends on it.
	// And the last look: Windows calls this right before it deletes, so the same
	// path must still lead to the item with the same mark. It makes the time for a swap
	// shorter, it is no lock. And the item Windows names must be the one we asked for:
	// a second one it would take along by itself is never deleted.
	sinkVtbl[winabi.IFileOperationProgressSink_PreDeleteItem] = windows.NewCallback(func(this *sink, flags uintptr, what *winabi.Obj) uintptr {
		named := shellPath(what)
		if !strings.EqualFold(named, this.item) || !leadsTo(this.item, this.mark) {
			this.swapped = true
			return winabi.E_ABORT
		}
		if flags&winabi.TSF_DELETE_RECYCLE_IF_POSSIBLE == 0 {
			this.vetoed = true
			return winabi.E_ABORT
		}
		return winabi.S_OK
	})
	return theSink
}
