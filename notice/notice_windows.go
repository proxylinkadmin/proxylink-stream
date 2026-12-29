// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

// Package notice is the "being viewed" notice: a
// separate process the service starts with the signed-in user's own token
// (Medium integrity, no SYSTEM privilege) when a session starts, and ends
// through a job object when the session ends. It gets its text on its
// command line and has NO channel: no pipe, no socket, no message it reads
// from anyone. It is in the picture, so the technician sees what the user
// sees.
//
// It stands in the BOTTOM RIGHT corner
// of the primary monitor's work area (never over the taskbar, its clock or
// its notification area), shows the whole sentence for 4 s, then folds into
// a small opaque mark ("ProxyLink · NP" beside an eye) that stays: never
// gone, never see-through, always on top, and a click on it opens the
// sentence again for 4 s. A click only ever OPENS it; nothing folds, moves,
// hides or closes it but the end of the session (the service's job object).
// A change (a new technician, new rights, text put on this PC) is a NEW
// notice process from the service, which begins open.
//
// It names no input, clipboard, hook or SAS call: it is in the view-only
// build too.
package notice

import (
	"errors"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                 = windows.NewLazySystemDLL("user32.dll")
	gdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	shell32                = windows.NewLazySystemDLL("shell32.dll")
	shcore                 = windows.NewLazySystemDLL("shcore.dll")
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procShowWindow         = user32.NewProc("ShowWindow")
	procBeginPaint         = user32.NewProc("BeginPaint")
	procEndPaint           = user32.NewProc("EndPaint")
	procDrawTextW          = user32.NewProc("DrawTextW")
	procGetClientRect      = user32.NewProc("GetClientRect")
	procFillRect           = user32.NewProc("FillRect")
	procFrameRect          = user32.NewProc("FrameRect")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procSetWindowPos       = user32.NewProc("SetWindowPos")
	procSetTimer           = user32.NewProc("SetTimer")
	procInvalidateRect     = user32.NewProc("InvalidateRect")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procMonitorFromPoint   = user32.NewProc("MonitorFromPoint")
	procGetMonitorInfoW    = user32.NewProc("GetMonitorInfoW")
	procLoadCursorW        = user32.NewProc("LoadCursorW")
	procSetCursor          = user32.NewProc("SetCursor")
	procIsWindowVisible    = user32.NewProc("IsWindowVisible")
	procSetDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procGetDpiForMonitor   = shcore.NewProc("GetDpiForMonitor")
	procSHAppBarMessage    = shell32.NewProc("SHAppBarMessage")
	procCreateSolidBrush   = gdi32.NewProc("CreateSolidBrush")
	procSetTextColor       = gdi32.NewProc("SetTextColor")
	procSetBkMode          = gdi32.NewProc("SetBkMode")
	procCreateFontW        = gdi32.NewProc("CreateFontW")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procEllipse            = gdi32.NewProc("Ellipse")
	procGetUILanguage      = kernel32.NewProc("GetUserDefaultUILanguage")
)

const (
	wsPopup        = 0x80000000
	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080
	wsExNoActivate = 0x08000000
	// NOT WS_EX_TRANSPARENT (it takes a click: a click opens it) and NOT
	// WS_EX_LAYERED (it is never see-through). A test reads this file.
	swShowNA = 8

	wmPaint             = 0x000F
	wmDestroy           = 0x0002
	wmClose             = 0x0010
	wmEraseBkgnd        = 0x0014
	wmSettingChange     = 0x001A
	wmSetCursor         = 0x0020
	wmMouseActivate     = 0x0021
	wmWindowPosChanging = 0x0046
	wmDisplayChange     = 0x007E
	wmNCHitTest         = 0x0084
	wmSysCommand        = 0x0112
	wmTimer             = 0x0113
	wmLButtonDown       = 0x0201
	wmLButtonUp         = 0x0202
	wmDpiChanged        = 0x02E0
	maNoActivate        = 3
	htClient            = 1

	swpNoActivate = 0x0010
	swpShowWindow = 0x0040
	swpHideWindow = 0x0080
	swpNoMove     = 0x0002
	swpNoSize     = 0x0001
	swpNoZOrder   = 0x0004
	hwndTopmost   = ^uintptr(0) // (HWND)-1

	dtLeft        = 0x0
	dtCenter      = 0x1
	dtVCenter     = 0x4
	dtWordBreak   = 0x10
	dtSingleLine  = 0x20
	dtCalcRect    = 0x400
	dtNoPrefix    = 0x800
	dtEditControl = 0x2000 // with dtWordBreak: a word longer than the line goes on in the next one
	dtEndEllipsis = 0x8000

	monitorDefaultToPrimary = 1
	abmGetTaskbarPos        = 5
	idcHand                 = 32649
	dpiPerMonitorV2         = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4

	timerID   = 1
	tickEvery = 250 // ms: the fold, the place, the top of the z-order

	colGround = 0x00261A12 // dark ground (BGR)
	colLit    = 0x0040C8F5 // amber (BGR): the one lit thing
	colMuted  = 0x00B4AAA0 // the hint
)

type rect struct{ L, T, R, B int32 }

type wndClassEx struct {
	Size, Style                     uint32
	WndProc                         uintptr
	ClsExtra, WndExtra              int32
	Instance, Icon, Cursor, BgBrush windows.Handle
	MenuName, ClassName             *uint16
	IconSm                          windows.Handle
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	_       uint32
}

type paintStruct struct {
	Hdc         windows.Handle
	Erase       int32
	Rc          rect
	Restore     int32
	IncUpdate   int32
	RgbReserved [32]byte
}

type monitorInfo struct {
	Size    uint32
	Monitor rect
	Work    rect
	Flags   uint32
}

type appBarData struct {
	Size            uint32
	Hwnd            uintptr
	CallbackMessage uint32
	Edge            uint32
	Rc              rect
	LParam          uintptr
}

type windowPos struct {
	Hwnd, InsertAfter uintptr
	X, Y, CX, CY      int32
	Flags             uint32
}

// Language: "el" when the user's Windows speaks Greek, else "en".
func Language() string {
	if procGetUILanguage.Find() != nil {
		return "en"
	}
	l, _, _ := procGetUILanguage.Call()
	if l&0x3FF == 0x08 {
		return "el"
	}
	return "en"
}

type state struct {
	hwnd  uintptr
	text  []uint16 // the whole sentence
	hint  []uint16 // its second line
	mark  []uint16 // folded: "ProxyLink · NP"
	fold  Fold
	open  bool // as drawn now
	want  Rect // where it stands now (pixels)
	dpi   int32
	big   uintptr // fonts for s.dpi
	small uintptr
	bg    uintptr
	lit   uintptr
	hand  uintptr
	ticks int
	// a notice for several people only (ShapeFor)
	many  bool
	shape Shape
	fit   [3]int32 // the space and the DPI the shape is for
	pt    int32    // of the text now; 0 = 10
	// a support session's notice only (support.go)
	end    []uint16 // the button's words; nil = no button
	button Rect     // where it is now, inside the window
	press  Press
}

func toRect(r rect) Rect { return Rect{r.L, r.T, r.R, r.B} }

func utf16(s string) []uint16 {
	u, _ := windows.UTF16FromString(s)
	return u
}

// primary: the primary monitor's rectangle, work area and effective DPI.
func primary() (mon, work Rect, dpi int32) {
	h, _, _ := procMonitorFromPoint.Call(0, monitorDefaultToPrimary) // POINT{0,0} by value
	mi := monitorInfo{Size: uint32(unsafe.Sizeof(monitorInfo{}))}
	procGetMonitorInfoW.Call(h, uintptr(unsafe.Pointer(&mi)))
	dpi = 96
	if procGetDpiForMonitor.Find() == nil {
		var x, y uint32
		if r, _, _ := procGetDpiForMonitor.Call(h, 0, uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&y))); r == 0 && x > 0 {
			dpi = int32(x)
		}
	}
	return toRect(mi.Monitor), toRect(mi.Work), dpi
}

// taskbar: the primary taskbar's rectangle and edge, or EdgeNone.
func taskbar() (Rect, int) {
	ab := appBarData{Size: uint32(unsafe.Sizeof(appBarData{}))}
	if r, _, _ := procSHAppBarMessage.Call(abmGetTaskbarPos, uintptr(unsafe.Pointer(&ab))); r == 0 {
		return Rect{}, EdgeNone
	}
	if ab.Edge > EdgeBottom {
		return Rect{}, EdgeNone
	}
	return toRect(ab.Rc), int(ab.Edge)
}

func (s *state) fonts(dpi int32) { s.fontsAt(dpi, 10) }

func (s *state) fontsAt(dpi, pt int32) {
	if dpi == s.dpi && s.big != 0 && pt == s.pt {
		return
	}
	s.pt = pt
	if s.big != 0 {
		procDeleteObject.Call(s.big)
	}
	if s.small != 0 {
		procDeleteObject.Call(s.small)
	}
	face := windows.StringToUTF16Ptr("Segoe UI")
	mk := func(pt, weight int32) uintptr {
		h := -(pt*dpi + 36) / 72
		f, _, _ := procCreateFontW.Call(uintptr(h), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(face)))
		return f
	}
	s.big, s.small, s.dpi = mk(pt, 600), mk(min(9, pt), 400), dpi
}

// measure: the size of txt in font f, wrapped at width w (w = 0: one line).
func measure(dc, f uintptr, txt []uint16, w int32) (int32, int32) { return measureAs(dc, f, txt, w, 0) }

// high: the height of a text of a notice for several people, wrapped at width w. Names are long there: a word
// longer than the line is broken. Without that Windows measures at a wider width than the one asked for and says
// nothing, and the last people are missing on the panel; so a width it did not keep never fits.
func high(dc, f uintptr, txt []uint16, w int32) int32 {
	got, h := measureAs(dc, f, txt, w, dtEditControl)
	if got > w {
		return 1 << 20
	}
	return h
}

func measureAs(dc, f uintptr, txt []uint16, w int32, more uintptr) (int32, int32) {
	procSelectObject.Call(dc, f)
	r := rect{0, 0, w, 0}
	fl := uintptr(dtCalcRect | dtNoPrefix)
	if w > 0 {
		fl |= dtWordBreak | more
	} else {
		fl |= dtSingleLine
	}
	procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&txt[0])), uintptr(len(txt)-1), uintptr(unsafe.Pointer(&r)), fl)
	return r.R - r.L, r.B - r.T
}

// layout: the size for the state and the place for it; moves the window and
// puts it on top. Called on every tick, so a taskbar moved, a DPI changed, a
// monitor added or the window pushed down by another topmost window are all
// put right within a quarter second.
func (s *state) layout(now time.Time, raise bool) {
	mon, work, dpi := primary()
	s.fonts(dpi)
	tb, edge := taskbar()
	s.open = s.fold.Open(now)
	margin := Scale(MarginDIP, dpi)
	dc, _, _ := procGetDC.Call(s.hwnd)
	var w, h int32
	if s.open {
		pad := Scale(PanelPadDIP, dpi)
		icon := Scale(MarkIconDIP, dpi)
		pw := Scale(PanelWidthDIP, dpi)
		if lim := work.W() - 2*margin; pw > lim {
			pw = lim
		}
		if min := Scale(MinPanelWidDIP, dpi); pw < min {
			pw = min
		}
		tw := pw - 3*pad - icon
		_, h1 := measure(dc, s.big, s.text, tw)
		_, h2 := measure(dc, s.small, s.hint, tw)
		w, h = pw, pad+h1+pad/2+h2+pad
		if s.many {
			w, h = s.shaped(dc, work, dpi)
		}
		if s.end != nil {
			h += Scale(ButtonHeightDIP, dpi) + pad/2
		}
	} else {
		pad := Scale(MarkPadDIP, dpi)
		icon := Scale(MarkIconDIP, dpi)
		tw, _ := measure(dc, s.big, s.mark, 0)
		w, h = pad+icon+pad/2+tw+pad, Scale(MarkHeightDIP, dpi)
		if s.end != nil {
			w += s.buttonWidth(dc) + Scale(ButtonEdgeDIP, dpi)
		}
	}
	bw := int32(0)
	if s.end != nil {
		bw = s.buttonWidth(dc)
	}
	procReleaseDC.Call(s.hwnd, dc)
	r := Place(mon, work, tb, edge, w, h, margin)
	if s.end != nil {
		s.button = ButtonAt(s.open, r.W(), r.H(), bw, dpi)
	}
	changed := r != s.want
	s.want = r
	fl := uintptr(swpNoActivate | swpShowWindow)
	if !raise {
		if !changed {
			return
		}
		fl |= swpNoZOrder
	}
	procSetWindowPos.Call(s.hwnd, hwndTopmost, uintptr(r.L), uintptr(r.T), uintptr(r.W()), uintptr(r.H()), fl)
	if changed {
		procInvalidateRect.Call(s.hwnd, 0, 1)
	}
}

// shaped: the open panel for several people. The search runs once for each space and DPI, not on every tick.
func (s *state) shaped(dc uintptr, work Rect, dpi int32) (w, h int32) {
	margin, pad := Scale(MarginDIP, dpi), Scale(PanelPadDIP, dpi)
	if at := [3]int32{work.W() - 2*margin, work.H() - 2*margin, dpi}; at != s.fit {
		s.fit = at
		s.shape = ShapeFor(at[0], at[1], dpi, func(w, pt int32) int32 {
			s.fontsAt(dpi, pt)
			return high(dc, s.big, s.text, w)
		}, func(w int32) int32 { return high(dc, s.small, s.hint, w) })
	}
	s.fontsAt(dpi, s.shape.Pt)
	tw := s.shape.W - 3*pad - Scale(MarkIconDIP, dpi)
	h = 2*pad + high(dc, s.big, s.text, tw)
	if s.shape.Hint {
		h += pad/2 + high(dc, s.small, s.hint, tw)
	}
	return s.shape.W, h
}

// ShapeAt: how the open notice with this text would stand on another screen: its work area and its DPI. For
// a test, where no screen of 1280x720 at 200% stands.
func ShapeAt(text, lang string, work Rect, dpi int32) (sh Shape, w, h int32) {
	s := &state{text: utf16(text), hint: utf16(Hint(lang))}
	dc, _, _ := procGetDC.Call(0)
	defer procReleaseDC.Call(0, dc)
	w, h = s.shaped(dc, work, dpi)
	return s.shape, w, h
}

func (s *state) buttonWidth(dc uintptr) int32 {
	w, _ := measure(dc, s.big, s.end, 0)
	return w + 2*Scale(ButtonPadDIP, s.dpi)
}

// paintButton: dark words on a lit ground, the one thing in the notice that asks to be pressed.
func (s *state) paintButton(dc uintptr) {
	r := rect{s.button.L, s.button.T, s.button.R, s.button.B}
	procFillRect.Call(dc, uintptr(unsafe.Pointer(&r)), s.lit)
	procSelectObject.Call(dc, s.big)
	procSetTextColor.Call(dc, colGround)
	procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&s.end[0])), uintptr(len(s.end)-1), uintptr(unsafe.Pointer(&r)), dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)
}

// mouse: the support notice's button. true = this message was the button's and nothing else's.
func (s *state) mouse(m uint32, l uintptr) bool {
	on := s.button.Has(int32(int16(l)), int32(int16(l>>16)))
	switch m {
	case wmLButtonDown:
		s.press.Down(on)
		return on
	case wmLButtonUp:
		if s.press.Up(on) {
			os.Exit(ExitEnd)
		}
		return on
	}
	return false
}

func (s *state) eye(dc uintptr, x, y, d int32) {
	old, _, _ := procSelectObject.Call(dc, s.lit)
	procEllipse.Call(dc, uintptr(x), uintptr(y), uintptr(x+d), uintptr(y+d))
	in := d * 2 / 5
	o := (d - in) / 2
	procSelectObject.Call(dc, s.bg)
	procEllipse.Call(dc, uintptr(x+o), uintptr(y+o), uintptr(x+o+in), uintptr(y+o+in))
	procSelectObject.Call(dc, old)
}

func (s *state) paint(h uintptr) {
	var ps paintStruct
	dc, _, _ := procBeginPaint.Call(h, uintptr(unsafe.Pointer(&ps)))
	var rc rect
	procGetClientRect.Call(h, uintptr(unsafe.Pointer(&rc)))
	procFillRect.Call(dc, uintptr(unsafe.Pointer(&rc)), s.bg)
	procFrameRect.Call(dc, uintptr(unsafe.Pointer(&rc)), s.lit) // a lit edge: seen on any wallpaper
	procSetBkMode.Call(dc, 1)
	icon := Scale(MarkIconDIP, s.dpi)
	if s.open {
		pad := Scale(PanelPadDIP, s.dpi)
		s.eye(dc, pad, pad+Scale(2, s.dpi), icon)
		x := pad + icon + pad
		tw := rc.R - x - pad
		procSelectObject.Call(dc, s.big)
		procSetTextColor.Call(dc, colLit)
		_, h1 := measure(dc, s.big, s.text, tw)
		long := uintptr(0)
		if s.many {
			h1, long = high(dc, s.big, s.text, tw), dtEditControl
		}
		r1 := rect{x, pad, x + tw, pad + h1}
		procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&s.text[0])), uintptr(len(s.text)-1), uintptr(unsafe.Pointer(&r1)), dtLeft|dtWordBreak|dtNoPrefix|long)
		procSelectObject.Call(dc, s.small)
		procSetTextColor.Call(dc, colMuted)
		r2 := rect{x, r1.B + pad/2, x + tw, rc.B - pad}
		if s.end != nil {
			r2.B = s.button.T - pad/2
		}
		if s.many && !s.shape.Hint {
			r2.B = r2.T
		}
		procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&s.hint[0])), uintptr(len(s.hint)-1), uintptr(unsafe.Pointer(&r2)), dtLeft|dtWordBreak|dtNoPrefix)
	} else {
		pad := Scale(MarkPadDIP, s.dpi)
		s.eye(dc, pad, (rc.B-icon)/2, icon)
		procSelectObject.Call(dc, s.big)
		procSetTextColor.Call(dc, colLit)
		r := rect{pad + icon + pad/2, 0, rc.R - pad, rc.B}
		if s.end != nil {
			r.R = s.button.L - pad
		}
		procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&s.mark[0])), uintptr(len(s.mark)-1), uintptr(unsafe.Pointer(&r)), dtLeft|dtVCenter|dtSingleLine|dtNoPrefix|dtEndEllipsis)
	}
	if s.end != nil {
		s.paintButton(dc)
	}
	procEndPaint.Call(h, uintptr(unsafe.Pointer(&ps)))
}

// Show draws the notice and runs its message loop until the process is ended
// (by the service's job object). It returns only on an error.
func Show(text, mark string) error { return show(text, mark, Language(), nil) }

// ShowPeople: ... for several people, or a guest: it begins open for `open` (0 = folded), and a click
// opens it for `again`. shown: the event the service waits for (winsvc, stood), set once the window stands; 0 = none.
func ShowPeople(text, mark string, open, again time.Duration, shown uintptr) error {
	return showFor(text, mark, Language(), nil, &[2]time.Duration{open, again}, shown)
}

// ShowSupport: ... of a support session, in the language the support tool speaks, with the button that
// ends the session. A press ends this process with ExitEnd.
func ShowSupport(text, mark, lang string) error {
	return show(text, mark, lang, utf16(EndLabel(lang)))
}

func show(text, mark, lang string, end []uint16) error {
	return showFor(text, mark, lang, end, nil, 0)
}

func showFor(text, mark, lang string, end []uint16, many *[2]time.Duration, shown uintptr) error {
	if text == "" || mark == "" {
		return errors.New("notice: no text")
	}
	runtime.LockOSThread()
	// Per-monitor DPI aware (V2) before any window: real pixels from the
	// monitor, fonts at its DPI. Windows before 1703: the old system-wide way.
	if procSetDpiAwarenessCtx.Find() == nil {
		procSetDpiAwarenessCtx.Call(dpiPerMonitorV2)
	} else {
		procSetProcessDPIAware.Call()
	}
	s := &state{text: utf16(text), hint: utf16(Hint(lang)), mark: utf16(mark), end: end}
	if end != nil {
		s.fold.For = SupportUnfoldFor
	}
	s.bg, _, _ = procCreateSolidBrush.Call(colGround)
	s.lit, _, _ = procCreateSolidBrush.Call(colLit)
	s.hand, _, _ = procLoadCursorW.Call(0, idcHand)
	cls, _ := windows.UTF16PtrFromString("ProxyLinkStreamNotice")
	proc := windows.NewCallback(func(h uintptr, m uint32, w, l uintptr) uintptr {
		if s.end != nil && s.mouse(m, l) {
			return 0
		}
		switch m {
		case wmPaint:
			s.paint(h)
			return 0
		case wmEraseBkgnd:
			return 1
		case wmNCHitTest:
			return htClient // no caption, no edge: it cannot be dragged or sized
		case wmMouseActivate:
			return maNoActivate // a click never takes the focus from the user's window
		case wmSetCursor:
			procSetCursor.Call(s.hand)
			return 1
		case wmLButtonUp:
			s.fold.Unfold(time.Now()) // a click only OPENS it
			s.layout(time.Now(), true)
			return 0
		case wmClose, wmSysCommand:
			return 0 // nothing closes, minimises or moves it but the end of the session
		case wmWindowPosChanging:
			// whoever asks (another program of this user, Win+D), it stays
			// where layout put it and stays shown
			wp := *(**windowPos)(unsafe.Pointer(&l)) // lParam is a WINDOWPOS* (vet-clean form)
			if s.want.W() > 0 {
				wp.X, wp.Y, wp.CX, wp.CY = s.want.L, s.want.T, s.want.W(), s.want.H()
				wp.Flags &^= swpNoMove | swpNoSize
			}
			wp.Flags &^= swpHideWindow
			return 0
		case wmTimer:
			s.ticks++
			s.layout(time.Now(), s.ticks%4 == 0) // back on top once a second
			if v, _, _ := procIsWindowVisible.Call(h); v == 0 {
				procShowWindow.Call(h, swShowNA)
			}
			return 0
		case wmDisplayChange, wmSettingChange, wmDpiChanged:
			s.layout(time.Now(), true)
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(h, uintptr(m), w, l)
		return r
	})
	wc := wndClassEx{WndProc: proc, ClassName: cls, BgBrush: windows.Handle(s.bg)}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, e := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return e
	}
	hw, _, e := procCreateWindowExW.Call(wsExTopmost|wsExToolWindow|wsExNoActivate, uintptr(unsafe.Pointer(cls)), 0,
		wsPopup, 0, 0, 1, 1, 0, 0, 0, 0)
	if hw == 0 {
		return e
	}
	s.hwnd = hw
	if s.fold.Start(time.Now()); many != nil {
		s.many, s.fold.For = true, many[1]
		s.fold.StartFor(many[0], time.Now())
	}
	if s.many { // also when it begins folded: a click opens it
		mon, work, dpi := primary()
		if work.Empty() {
			work = mon
		}
		dc, _, _ := procGetDC.Call(hw)
		s.shaped(dc, work, dpi)
		procReleaseDC.Call(hw, dc)
		if err := s.shape.Refused(); err != nil {
			return err // the process ends, and the service keeps the notice before it (ChangeNotice)
		}
	}
	s.layout(time.Now(), true)
	procShowWindow.Call(hw, swShowNA)
	if shown != 0 {
		_ = windows.SetEvent(windows.Handle(shown))
	}
	procSetTimer.Call(hw, timerID, tickEvery, 0)
	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return errors.New("notice: the message loop ended")
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
