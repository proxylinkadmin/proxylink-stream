// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

import (
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

const Available = true

// SecureDesktops: the input desktops besides "Default" this build types and
// clicks on: "Winlogon" holds the sign-in box, the lock screen's
// password box, the Ctrl+Alt+Del menu and a UAC prompt on the secure
// desktop. The worker is SYSTEM in the console session and already attached
// there for the picture; the injector's thread attaches the same way. Never
// a password-protected screen saver's desktop or a name we do not know.
var SecureDesktops = []string{"Winlogon"}

var (
	user32                                  = windows.NewLazySystemDLL("user32.dll")
	procSendInput                           = user32.NewProc("SendInput")
	procOpenInputDesktop                    = user32.NewProc("OpenInputDesktop")
	procSetThreadDesktop                    = user32.NewProc("SetThreadDesktop")
	procGetThreadDesktop                    = user32.NewProc("GetThreadDesktop")
	procCloseDesktop                        = user32.NewProc("CloseDesktop")
	procGetUserObjectInformationW           = user32.NewProc("GetUserObjectInformationW")
	procGetSystemMetrics                    = user32.NewProc("GetSystemMetrics")
	procGetForegroundWindow                 = user32.NewProc("GetForegroundWindow")
	procGetGUIThreadInfo                    = user32.NewProc("GetGUIThreadInfo")
	procGetClassNameW                       = user32.NewProc("GetClassNameW")
	procGetWindowLongW                      = user32.NewProc("GetWindowLongW")
	procSendMessageTimeoutW                 = user32.NewProc("SendMessageTimeoutW")
	procGetWindowThreadProcessId            = user32.NewProc("GetWindowThreadProcessId")
	procGetKeyboardLayout                   = user32.NewProc("GetKeyboardLayout")
	procSetProcessDpiAwarenessContext       = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetThreadDpiAwarenessContext        = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetThreadDpiAwarenessContext        = user32.NewProc("GetThreadDpiAwarenessContext")
	procGetAwarenessFromDpiAwarenessContext = user32.NewProc("GetAwarenessFromDpiAwarenessContext")
	procGetCursorPos                        = user32.NewProc("GetCursorPos")
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	keyExtended = 0x0001
	keyUp       = 0x0002
	keyUnicode  = 0x0004
	keyScancode = 0x0008

	mMove       = 0x0001
	mLeftDown   = 0x0002
	mLeftUp     = 0x0004
	mRightDown  = 0x0008
	mRightUp    = 0x0010
	mMiddleDown = 0x0020
	mMiddleUp   = 0x0040
	mXDown      = 0x0080
	mXUp        = 0x0100
	mWheel      = 0x0800
	mHWheel     = 0x1000
	mVirtual    = 0x4000
	mAbsolute   = 0x8000

	smCXScreen        = 0
	smCYScreen        = 1
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	smCMonitors       = 80

	wmGetTextLength = 0x000E
	smtoAbortIfHung = 0x0002

	// GUITHREADINFO.flags: a menu of that window is open and has the keys.
	guiInMenu, guiSystemMenu, guiPopupMenu = 0x4, 0x8, 0x10

	uoiName = 2
	// desktopReadObjects (DESKTOP_READOBJECTS): all a name read needs. Attaching
	// keeps GENERIC_ALL, the open the capture thread uses, as our tests showed.
	desktopReadObjects = 0x0001
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 is the handle value -4.
	perMonitorV2       = ^uintptr(3)
	dpiAwarePerMonitor = 2
)

// Prepare is called by the worker before anything else touches the screen:
// it asks for per-monitor DPI awareness (v2) for the whole process. The
// capture's own SetProcessDPIAware then fails harmlessly (the first call
// wins). Whether it held is read per thread by the injector: without it,
// input is refused (a DPI-scaled layout is not the physical framebuffer).
func Prepare() error {
	if err := procSetProcessDpiAwarenessContext.Find(); err != nil {
		return fmt.Errorf("SetProcessDpiAwarenessContext: %w (Windows 10 1703 or later)", err)
	}
	r, _, e := procSetProcessDpiAwarenessContext.Call(perMonitorV2)
	if r == 0 {
		return fmt.Errorf("SetProcessDpiAwarenessContext: %w", e)
	}
	return nil
}

// winInjector runs every call on ONE OS thread that it never leaves (the
// thread's desktop is what SendInput writes to). It owns no window and no
// hook, or SetThreadDesktop fails.
type winInjector struct {
	input.Late // a text into a field that handles its keys late (Text)
	calls      chan func()
	desk       uintptr
	name       string // the desktop the thread is attached to
	approved   string // the desktop the applier approved; nothing is sent elsewhere
	dpiOK      bool
	home       uintptr // the thread's own desktop at the start (not ours to close)
	closed     bool    // Close ran: every later call does nothing
}

// New starts the injector's thread. It attaches to nothing until the applier
// approves a desktop.
func New() (input.Injector, error) {
	w := &winInjector{calls: make(chan func())}
	go func() {
		// Locked for life and never unlocked: the thread's desktop changes, so
		// when the goroutine ends (Close) Go ends the thread with it instead of
		// handing it to other code.
		runtime.LockOSThread()
		w.home, _, _ = procGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
		for f := range w.calls {
			f()
		}
	}()
	var err error
	w.do(func() {
		if procSetThreadDpiAwarenessContext.Find() == nil {
			procSetThreadDpiAwarenessContext.Call(perMonitorV2)
		}
		if procGetThreadDpiAwarenessContext.Find() == nil && procGetAwarenessFromDpiAwarenessContext.Find() == nil {
			c, _, _ := procGetThreadDpiAwarenessContext.Call()
			a, _, _ := procGetAwarenessFromDpiAwarenessContext.Call(c)
			w.dpiOK = a == dpiAwarePerMonitor
		}
		_, err = w.inputName()
	})
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (w *winInjector) do(f func()) {
	if w.closed {
		return
	}
	done := make(chan struct{})
	w.calls <- func() { defer close(done); f() }
	<-done
}

// Close: the session ended. The thread leaves the desktop it was attached to
// (possibly the secure one) for its own, the handle is closed, and the
// thread ends. Called once, from the applier's goroutine, after the last key-up.
func (w *winInjector) Close() {
	if w.closed {
		return
	}
	w.do(func() {
		if w.desk != 0 {
			if w.home != 0 {
				procSetThreadDesktop.Call(w.home)
			}
			procCloseDesktop.Call(w.desk) // fails harmlessly while the thread still uses it
			w.desk, w.name = 0, ""
		}
		w.approved = ""
	})
	w.closed = true
	close(w.calls)
}

// openInput: a handle to the input desktop with the given access, and its
// name (the caller closes the handle or keeps it).
func openInput(access uintptr) (uintptr, string, error) {
	h, _, e := procOpenInputDesktop.Call(0, 0, access)
	if h == 0 {
		return 0, "", fmt.Errorf("OpenInputDesktop: %w", e)
	}
	var buf [256]uint16
	var need uint32
	if r, _, e := procGetUserObjectInformationW.Call(h, uoiName, uintptr(unsafe.Pointer(&buf[0])), unsafe.Sizeof(buf), uintptr(unsafe.Pointer(&need))); r == 0 {
		procCloseDesktop.Call(h)
		return 0, "", fmt.Errorf("GetUserObjectInformation: %w", e)
	}
	return h, syscall.UTF16ToString(buf[:]), nil
}

// inputName READS the input desktop's name; it never attaches (on the
// injector's thread).
func (w *winInjector) inputName() (string, error) {
	h, name, err := openInput(desktopReadObjects)
	if err != nil {
		return "", err
	}
	procCloseDesktop.Call(h)
	return name, nil
}

// attach: put the thread on the input desktop, but only if its name is want
// (on the injector's thread).
func (w *winInjector) attach(want string) error {
	h, name, err := openInput(winabi.GENERIC_ALL)
	if err != nil {
		return err
	}
	if name != want {
		procCloseDesktop.Call(h)
		return input.ErrDesktopChanged
	}
	if r, _, e := procSetThreadDesktop.Call(h); r == 0 {
		procCloseDesktop.Call(h)
		return fmt.Errorf("SetThreadDesktop(%s): %w", name, e)
	}
	if w.desk != 0 {
		procCloseDesktop.Call(w.desk)
	}
	w.desk, w.name = h, name
	return nil
}

// Desktop: the input desktop's name, read without attaching ("" = unknown:
// the applier refuses input). A desktop change therefore leaves the thread on
// the old desktop, and the applier's key-ups go there.
func (w *winInjector) Desktop() string {
	var n string
	w.do(func() {
		n, _ = w.inputName()
	})
	return n
}

// Approve: attach to the input desktop if it is desk, and send nowhere else
// until the next Approve.
func (w *winInjector) Approve(desk string) error {
	if w.closed {
		return input.ErrDesktopChanged
	}
	var err error
	w.do(func() {
		w.approved = ""
		if w.desk != 0 && w.name == desk {
			if n, e := w.inputName(); e != nil || n != desk {
				err = input.ErrDesktopChanged
				return
			}
		} else if err = w.attach(desk); err != nil {
			return
		}
		w.approved = desk
	})
	return err
}

// send: SendInput through input.Deliver: a short insert is followed by a look
// at the input desktop; on another desktop than the approved one nothing more
// is sent; on the same one, ONLY the rest is sent, once.
func (w *winInjector) send(in []winabi.INPUT) error {
	if w.closed {
		return &input.InsertError{N: 0, M: len(in), Changed: true}
	}
	var err error
	w.do(func() {
		if w.approved == "" || w.name != w.approved {
			err = &input.InsertError{N: 0, M: len(in), Changed: true}
			return
		}
		err = input.Deliver(in, w.approved,
			func(rest []winabi.INPUT) int {
				n, _, _ := procSendInput.Call(uintptr(len(rest)), uintptr(unsafe.Pointer(&rest[0])), unsafe.Sizeof(rest[0]))
				return int(n)
			},
			func() string { n, _ := w.inputName(); return n },
			func() error { return w.attach(w.approved) })
	})
	return err
}

func keyInput(scan uint16, flags uint32) winabi.INPUT {
	var in winabi.INPUT
	in.Type = inputKeyboard
	ki := (*winabi.KEYBDINPUT)(unsafe.Pointer(&in.Mi))
	ki.WScan, ki.DwFlags = scan, flags
	return in
}

// Key: a scan code, so the PC's own active layout makes the character
// (Greek or English, dead keys and AltGr as on a keyboard plugged in).
func (w *winInjector) Key(scan uint16, ext, down bool) error {
	f := uint32(keyScancode)
	if ext {
		f |= keyExtended
	}
	if !down {
		f |= keyUp
	}
	w.Acts(keySettle)
	return w.send([]winabi.INPUT{keyInput(scan, f)})
}

// Text: Unicode units typed as they are, whatever the PC's layout (a phone's
// keyboard, an IME, "Type text"). Never used for a key that has a code.
func (w *winInjector) Text(units []uint16) error { return w.Type(lateField{w}, units) }

func (w *winInjector) sendText(units []uint16) error {
	in := make([]winabi.INPUT, 0, 2*len(units))
	for _, u := range units {
		in = append(in, keyInput(u, keyUnicode), keyInput(u, keyUnicode|keyUp))
	}
	return w.send(in)
}

// lateReaderClass: the text field of Windows 11's Notepad. A Unicode key event does not carry its
// character: the program asks Windows for it when it handles the event. This field handles events late and
// gets the LAST character that was sent, for each of them: "The quick" became "The ......", and with a
// pause of even 100 ms between two characters some were still wrong. Posted character
// messages (WM_CHAR) carry their character, but the field mixes up their order while several wait: of 1,000
// some stood elsewhere in 4 of 12 runs, also when nothing asked it anything meanwhile, and also in pieces of 50
// that each waited for the one before. So it gets each text whole (input.Late). Every other
// program read the events right, so nothing changes for them.
const lateReaderClass = "RichEditD2DPT"

// How long after a key or a button its effect is taken to have arrived in that field. A click may bring
// another window to the front, and that window may be slow to take the keyboard.
const (
	keySettle    = 150 * time.Millisecond
	buttonSettle = 500 * time.Millisecond
)

type guiThreadInfo struct {
	size, flags                                           uint32
	active, focus, capture, menuOwner, moveSize, caretWnd uintptr
	caret                                                 [4]int32
}

// lateField: Windows for input.Late, which decides. All but Step and Keys on the injector's thread.
type lateField struct{ w *winInjector }

func (f lateField) Step(g func())             { f.w.do(g) }
func (f lateField) Keys(units []uint16) error { return f.w.sendText(units) }

func (f lateField) Here() bool {
	n, err := f.w.inputName()
	return err == nil && n == f.w.approved
}

// Focus: also 0 while a menu is open: the menu has the keys then, and the focus still names the field behind it.
func (f lateField) Focus() uintptr {
	if f.w.approved != "Default" || f.w.name != f.w.approved {
		return 0
	}
	g := guiThreadInfo{}
	g.size = uint32(unsafe.Sizeof(g))
	if r, _, _ := procGetGUIThreadInfo.Call(0, uintptr(unsafe.Pointer(&g))); r == 0 || g.focus == 0 || g.flags&(guiInMenu|guiSystemMenu|guiPopupMenu) != 0 {
		return 0 // 0 in the call: the foreground thread
	}
	var class [64]uint16
	if n, _, _ := procGetClassNameW.Call(g.focus, uintptr(unsafe.Pointer(&class[0])), uintptr(len(class))); n == 0 || windows.UTF16ToString(class[:]) != lateReaderClass {
		return 0
	}
	return g.focus
}

const (
	emReplaceSel  = 0x00C2
	emScrollCaret = 0x00B7
	esReadOnly    = 0x0800
	gwlStyle      = ^uintptr(15) // -16
)

func (f lateField) Answers(h uintptr, within time.Duration) bool {
	return ask(h, wmGetTextLength, 0, nil, within)
}

func (f lateField) ReadOnly(h uintptr) bool {
	st, _, _ := procGetWindowLongW.Call(h, gwlStyle)
	return st&esReadOnly != 0
}

func (f lateField) Put(h uintptr, text []uint16, within time.Duration) bool {
	text = append(text, 0)
	if !ask(h, emReplaceSel, 1, unsafe.Pointer(&text[0]), within) {
		return false
	}
	ask(h, emScrollCaret, 0, nil, 100*time.Millisecond) // the technician sees the end of it, as after typing
	return true
}

// ask sends the message and waits until it is answered, at most for d. On the injector's thread.
func ask(h, msg, wp uintptr, lp unsafe.Pointer, d time.Duration) bool {
	var answer uintptr
	r, _, _ := procSendMessageTimeoutW.Call(h, msg, wp, uintptr(lp), smtoAbortIfHung, uintptr(d.Milliseconds()), uintptr(unsafe.Pointer(&answer)))
	return r != 0
}

func mouse(flags uint32, data int32, nx, ny int32) winabi.INPUT {
	var in winabi.INPUT
	in.Type = inputMouse
	in.Mi.Dx, in.Mi.Dy, in.Mi.MouseData, in.Mi.DwFlags = nx, ny, uint32(data), flags
	return in
}

const at = mMove | mAbsolute | mVirtual

func (w *winInjector) Move(nx, ny int32) error { return w.send([]winabi.INPUT{mouse(at, 0, nx, ny)}) }

// Nudge sends one mouse message that moves nothing and presses nothing: it wakes a display that is off
// (package awake, when Windows' own way did not). Only on a desktop input may reach.
func Nudge() error {
	i, err := New()
	if err != nil {
		return err
	}
	w := i.(*winInjector)
	defer w.Close()
	desk := w.Desktop()
	if desk != "Default" && !slices.Contains(SecureDesktops, desk) {
		return fmt.Errorf("the input desktop is %q", desk)
	}
	if err := w.Approve(desk); err != nil {
		return err
	}
	return w.send([]winabi.INPUT{mouse(mMove, 0, 0, 0)})
}

func (w *winInjector) Button(b byte, down, move bool, nx, ny int32) error {
	var f uint32
	var data int32
	switch b {
	case input.BtnLeft:
		f = pick(down, mLeftDown, mLeftUp)
	case input.BtnRight:
		f = pick(down, mRightDown, mRightUp)
	case input.BtnMiddle:
		f = pick(down, mMiddleDown, mMiddleUp)
	case input.BtnX1, input.BtnX2:
		f = pick(down, mXDown, mXUp)
		data = int32(b - input.BtnX1 + 1) // XBUTTON1 = 1, XBUTTON2 = 2
	default:
		return fmt.Errorf("button %d", b)
	}
	if move {
		f |= at
	}
	w.Acts(buttonSettle)
	return w.send([]winabi.INPUT{mouse(f, data, nx, ny)})
}

// Wheel: dy > 0 scrolls up (away from the user), dx > 0 right, in 1/120
// notch units (the page converts the browser's deltas to that).
func (w *winInjector) Wheel(dy, dx int16, nx, ny int32) error {
	in := []winabi.INPUT{mouse(at, 0, nx, ny)}
	if dy != 0 {
		in = append(in, mouse(mWheel, int32(dy), 0, 0))
	}
	if dx != 0 {
		in = append(in, mouse(mHWheel, int32(dx), 0, 0))
	}
	return w.send(in)
}

// Pointer: where the pointer is, on the user's desktop. Windows answers any thread that is on that desktop,
// so it is asked on the caller's and not on the injector's, which may be on another one. While a secure
// desktop is shown there is no answer.
func (w *winInjector) Pointer() (x, y int32, ok bool) {
	var p struct{ x, y int32 }
	r, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	return p.x, p.y, r != 0
}

func pick(c bool, a, b uint32) uint32 {
	if c {
		return a
	}
	return b
}

func metric(i uintptr) int32 { r, _, _ := procGetSystemMetrics.Call(i); return int32(r) }

// Geometry: the captured output is the primary monitor at (0,0) (both capture
// paths take it), the virtual screen spans every monitor. Physical pixels
// only when the thread is per-monitor DPI aware.
func (w *winInjector) Geometry() (out, virt input.Rect, ok bool) {
	w.do(func() {
		if !w.dpiOK {
			return
		}
		out = input.Rect{W: metric(smCXScreen), H: metric(smCYScreen)}
		virt = input.Rect{Left: metric(smXVirtualScreen), Top: metric(smYVirtualScreen), W: metric(smCXVirtualScreen), H: metric(smCYVirtualScreen)}
		ok = out.W > 0 && out.H > 0 && virt.W > 1 && virt.H > 1
	})
	return
}

// ScreenGeometry: Geometry and how many monitors Windows counts now
// (SM_CMONITORS), read in one trip to the injector's thread. The applier asks
// it per pointer event once the picture is of a screen the capture named, and
// compares both with what the capture counted then.
func (w *winInjector) ScreenGeometry() (out, virt input.Rect, monitors int, ok bool) {
	w.do(func() {
		if !w.dpiOK {
			return
		}
		out = input.Rect{W: metric(smCXScreen), H: metric(smCYScreen)}
		virt = input.Rect{Left: metric(smXVirtualScreen), Top: metric(smYVirtualScreen), W: metric(smCXVirtualScreen), H: metric(smCYVirtualScreen)}
		monitors = int(metric(smCMonitors))
		ok = out.W > 0 && out.H > 0 && virt.W > 1 && virt.H > 1
	})
	return
}

// Layout: the LANGID of the keyboard layout of the foreground window's
// thread: the layout the PC's user is typing with now.
func (w *winInjector) Layout() uint16 {
	var lang uint16
	w.do(func() {
		hw, _, _ := procGetForegroundWindow.Call()
		if hw == 0 {
			return
		}
		tid, _, _ := procGetWindowThreadProcessId.Call(hw, 0)
		hkl, _, _ := procGetKeyboardLayout.Call(tid)
		lang = uint16(hkl & 0xFFFF)
	})
	return lang
}
