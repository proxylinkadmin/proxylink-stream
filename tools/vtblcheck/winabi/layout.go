// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winabi

import "unsafe"

// The structs below are passed to Windows by pointer. Go lays a struct out by
// the same rules as C on amd64 (natural alignment), and the Layouts table at
// the bottom lets the checker prove size and field offsets against mingw-w64.

// File ids and rename by handle.
type FILE_ID_INFO struct {
	VolumeSerialNumber uint64
	FileId             [16]byte
}
type FILE_ID_DESCRIPTOR struct {
	DwSize uint32
	Type   uint32
	FileId [2]uint64 // the union: the 64-bit id in the first half, or all 16 bytes
}

// FILE_RENAME_INFO without its variable tail: FileName begins at offset 20.
type FILE_RENAME_INFO struct {
	ReplaceIfExists uint32
	RootDirectory   uintptr
	FileNameLength  uint32
	FileName        [1]uint16
}

type POINT struct{ X, Y int32 }
type RECT struct{ Left, Top, Right, Bottom int32 }

type DXGI_RATIONAL struct{ Numerator, Denominator uint32 }

type DXGI_MODE_DESC struct {
	Width, Height    uint32
	RefreshRate      DXGI_RATIONAL
	Format           uint32
	ScanlineOrdering uint32
	Scaling          uint32
}

type DXGI_OUTDUPL_DESC struct {
	ModeDesc                   DXGI_MODE_DESC
	Rotation                   uint32
	DesktopImageInSystemMemory int32
}

type DXGI_OUTDUPL_POINTER_POSITION struct {
	Position POINT
	Visible  int32
}

type DXGI_OUTDUPL_FRAME_INFO struct {
	LastPresentTime           int64
	LastMouseUpdateTime       int64
	AccumulatedFrames         uint32
	RectsCoalesced            int32
	ProtectedContentMaskedOut int32
	PointerPosition           DXGI_OUTDUPL_POINTER_POSITION
	TotalMetadataBufferSize   uint32
	PointerShapeBufferSize    uint32
}

type DXGI_OUTDUPL_MOVE_RECT struct {
	SourcePoint     POINT
	DestinationRect RECT
}

type D3D11_BOX struct{ Left, Top, Front, Right, Bottom, Back uint32 }

type DXGI_MAPPED_RECT struct {
	Pitch int32
	PBits *byte
}

type DXGI_OUTPUT_DESC struct {
	DeviceName         [32]uint16
	DesktopCoordinates RECT
	AttachedToDesktop  int32
	Rotation           uint32
	Monitor            uintptr
}

type LUID struct {
	LowPart  uint32
	HighPart int32
}

type DXGI_ADAPTER_DESC struct {
	Description           [128]uint16
	VendorId              uint32
	DeviceId              uint32
	SubSysId              uint32
	Revision              uint32
	DedicatedVideoMemory  uintptr
	DedicatedSystemMemory uintptr
	SharedSystemMemory    uintptr
	AdapterLuid           LUID
}

type DXGI_SAMPLE_DESC struct{ Count, Quality uint32 }

type D3D11_TEXTURE2D_DESC struct {
	Width, Height  uint32
	MipLevels      uint32
	ArraySize      uint32
	Format         uint32
	SampleDesc     DXGI_SAMPLE_DESC
	Usage          uint32
	BindFlags      uint32
	CPUAccessFlags uint32
	MiscFlags      uint32
}

type D3D11_MAPPED_SUBRESOURCE struct {
	PData      *byte
	RowPitch   uint32
	DepthPitch uint32
}

type BITMAPINFOHEADER struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type MFT_REGISTER_TYPE_INFO struct {
	GuidMajorType GUID
	GuidSubtype   GUID
}

type MFT_OUTPUT_STREAM_INFO struct {
	DwFlags     uint32
	CbSize      uint32
	CbAlignment uint32
}

type MFT_OUTPUT_DATA_BUFFER struct {
	DwStreamID uint32
	PSample    unsafe.Pointer // IMFSample*
	DwStatus   uint32
	PEvents    unsafe.Pointer // IMFCollection*
}

// VARIANT, as far as we use it: a type tag and one scalar.
type VARIANT struct {
	Vt        uint16
	Reserved1 uint16
	Reserved2 uint16
	Reserved3 uint16
	Val       uint64
	_         uint64
}

// EXCEPTION_RECORD (amd64), read by the worker's crash line only.
type EXCEPTION_RECORD struct {
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uintptr
	ExceptionAddress     uintptr
	NumberParameters     uint32
	_                    uint32
	ExceptionInformation [15]uintptr
}

// EXCEPTION_POINTERS: what an unhandled-exception filter is given.
type EXCEPTION_POINTERS struct {
	ExceptionRecord *EXCEPTION_RECORD
	ContextRecord   uintptr
}

// Field is one field offset to check.
type Field struct {
	C      string // the field as C names it
	Offset uintptr
}

// Layout is one struct to check.
type Layout struct {
	C      string // the C type name
	Size   uintptr
	Fields []Field
}

// Input (package inject passes these to Windows; checked here so the
// view-only build's checker covers them too: these are layouts, not calls).
type MOUSEINPUT struct {
	Dx, Dy    int32
	MouseData uint32
	DwFlags   uint32
	Time      uint32
	_         uint32
	ExtraInfo uintptr
}

type KEYBDINPUT struct {
	WVk       uint16
	WScan     uint16
	DwFlags   uint32
	Time      uint32
	_         uint32
	ExtraInfo uintptr
}

// INPUT: the union holds the largest member, MOUSEINPUT (32 bytes); a
// keyboard event is written into the same bytes as a KEYBDINPUT.
type INPUT struct {
	Type uint32
	_    uint32
	Mi   MOUSEINPUT
}

// GUITHREADINFO (keyprobe: which window has the keyboard focus).
type GUITHREADINFO struct {
	CbSize        uint32
	Flags         uint32
	HwndActive    uintptr
	HwndFocus     uintptr
	HwndCapture   uintptr
	HwndMenuOwner uintptr
	HwndMoveSize  uintptr
	HwndCaret     uintptr
	RcCaret       [4]int32
}

// Layouts: every struct above, with every field a caller reads or writes.
var Layouts = func() []Layout {
	var (
		g  GUID
		fi DXGI_OUTDUPL_FRAME_INFO
		dd DXGI_OUTDUPL_DESC
		mv DXGI_OUTDUPL_MOVE_RECT
		bx D3D11_BOX
		mr DXGI_MAPPED_RECT
		od DXGI_OUTPUT_DESC
		ad DXGI_ADAPTER_DESC
		td D3D11_TEXTURE2D_DESC
		ms D3D11_MAPPED_SUBRESOURCE
		bi BITMAPINFOHEADER
		rt MFT_REGISTER_TYPE_INFO
		si MFT_OUTPUT_STREAM_INFO
		ob MFT_OUTPUT_DATA_BUFFER
		v  VARIANT
		er EXCEPTION_RECORD
		ep EXCEPTION_POINTERS
		mi MOUSEINPUT
		ki KEYBDINPUT
		in INPUT
		gt GUITHREADINFO
		ii FILE_ID_INFO
		de FILE_ID_DESCRIPTOR
		ri FILE_RENAME_INFO
	)
	return []Layout{
		{"GUITHREADINFO", unsafe.Sizeof(gt), []Field{{"cbSize", unsafe.Offsetof(gt.CbSize)}, {"flags", unsafe.Offsetof(gt.Flags)},
			{"hwndActive", unsafe.Offsetof(gt.HwndActive)}, {"hwndFocus", unsafe.Offsetof(gt.HwndFocus)}, {"rcCaret", unsafe.Offsetof(gt.RcCaret)}}},
		{"FILE_ID_INFO", unsafe.Sizeof(ii), []Field{{"VolumeSerialNumber", unsafe.Offsetof(ii.VolumeSerialNumber)}, {"FileId", unsafe.Offsetof(ii.FileId)}}},
		{"FILE_ID_DESCRIPTOR", unsafe.Sizeof(de), []Field{{"dwSize", unsafe.Offsetof(de.DwSize)}, {"Type", unsafe.Offsetof(de.Type)}, {"FileId", unsafe.Offsetof(de.FileId)}}},
		{"FILE_RENAME_INFO", unsafe.Sizeof(ri), []Field{{"ReplaceIfExists", unsafe.Offsetof(ri.ReplaceIfExists)}, {"RootDirectory", unsafe.Offsetof(ri.RootDirectory)},
			{"FileNameLength", unsafe.Offsetof(ri.FileNameLength)}, {"FileName", unsafe.Offsetof(ri.FileName)}}},
		{"MOUSEINPUT", unsafe.Sizeof(mi), []Field{{"dx", unsafe.Offsetof(mi.Dx)}, {"dy", unsafe.Offsetof(mi.Dy)}, {"mouseData", unsafe.Offsetof(mi.MouseData)},
			{"dwFlags", unsafe.Offsetof(mi.DwFlags)}, {"time", unsafe.Offsetof(mi.Time)}, {"dwExtraInfo", unsafe.Offsetof(mi.ExtraInfo)}}},
		{"KEYBDINPUT", unsafe.Sizeof(ki), []Field{{"wVk", unsafe.Offsetof(ki.WVk)}, {"wScan", unsafe.Offsetof(ki.WScan)},
			{"dwFlags", unsafe.Offsetof(ki.DwFlags)}, {"time", unsafe.Offsetof(ki.Time)}, {"dwExtraInfo", unsafe.Offsetof(ki.ExtraInfo)}}},
		{"INPUT", unsafe.Sizeof(in), []Field{{"type", unsafe.Offsetof(in.Type)}, {"mi", unsafe.Offsetof(in.Mi)}, {"ki", unsafe.Offsetof(in.Mi)}}},
		{"GUID", unsafe.Sizeof(g), []Field{{"Data1", unsafe.Offsetof(g.Data1)}, {"Data2", unsafe.Offsetof(g.Data2)}, {"Data3", unsafe.Offsetof(g.Data3)}, {"Data4", unsafe.Offsetof(g.Data4)}}},
		{"DXGI_OUTDUPL_FRAME_INFO", unsafe.Sizeof(fi), []Field{
			{"LastPresentTime", unsafe.Offsetof(fi.LastPresentTime)}, {"LastMouseUpdateTime", unsafe.Offsetof(fi.LastMouseUpdateTime)},
			{"AccumulatedFrames", unsafe.Offsetof(fi.AccumulatedFrames)}, {"RectsCoalesced", unsafe.Offsetof(fi.RectsCoalesced)},
			{"ProtectedContentMaskedOut", unsafe.Offsetof(fi.ProtectedContentMaskedOut)}, {"PointerPosition", unsafe.Offsetof(fi.PointerPosition)},
			{"TotalMetadataBufferSize", unsafe.Offsetof(fi.TotalMetadataBufferSize)}, {"PointerShapeBufferSize", unsafe.Offsetof(fi.PointerShapeBufferSize)}}},
		{"DXGI_OUTDUPL_DESC", unsafe.Sizeof(dd), []Field{
			{"ModeDesc.Width", unsafe.Offsetof(dd.ModeDesc) + unsafe.Offsetof(dd.ModeDesc.Width)}, {"ModeDesc.Height", unsafe.Offsetof(dd.ModeDesc) + unsafe.Offsetof(dd.ModeDesc.Height)},
			{"ModeDesc.Format", unsafe.Offsetof(dd.ModeDesc) + unsafe.Offsetof(dd.ModeDesc.Format)},
			{"Rotation", unsafe.Offsetof(dd.Rotation)}, {"DesktopImageInSystemMemory", unsafe.Offsetof(dd.DesktopImageInSystemMemory)}}},
		{"DXGI_OUTDUPL_MOVE_RECT", unsafe.Sizeof(mv), []Field{{"SourcePoint", unsafe.Offsetof(mv.SourcePoint)}, {"DestinationRect", unsafe.Offsetof(mv.DestinationRect)}}},
		{"D3D11_BOX", unsafe.Sizeof(bx), []Field{{"left", unsafe.Offsetof(bx.Left)}, {"top", unsafe.Offsetof(bx.Top)}, {"front", unsafe.Offsetof(bx.Front)},
			{"right", unsafe.Offsetof(bx.Right)}, {"bottom", unsafe.Offsetof(bx.Bottom)}, {"back", unsafe.Offsetof(bx.Back)}}},
		{"DXGI_MAPPED_RECT", unsafe.Sizeof(mr), []Field{{"Pitch", unsafe.Offsetof(mr.Pitch)}, {"pBits", unsafe.Offsetof(mr.PBits)}}},
		{"DXGI_OUTPUT_DESC", unsafe.Sizeof(od), []Field{
			{"DeviceName", unsafe.Offsetof(od.DeviceName)}, {"DesktopCoordinates", unsafe.Offsetof(od.DesktopCoordinates)},
			{"AttachedToDesktop", unsafe.Offsetof(od.AttachedToDesktop)}, {"Rotation", unsafe.Offsetof(od.Rotation)}, {"Monitor", unsafe.Offsetof(od.Monitor)}}},
		{"DXGI_ADAPTER_DESC", unsafe.Sizeof(ad), []Field{
			{"Description", unsafe.Offsetof(ad.Description)}, {"VendorId", unsafe.Offsetof(ad.VendorId)}, {"DeviceId", unsafe.Offsetof(ad.DeviceId)},
			{"DedicatedVideoMemory", unsafe.Offsetof(ad.DedicatedVideoMemory)}, {"AdapterLuid", unsafe.Offsetof(ad.AdapterLuid)}}},
		{"D3D11_TEXTURE2D_DESC", unsafe.Sizeof(td), []Field{
			{"Width", unsafe.Offsetof(td.Width)}, {"Height", unsafe.Offsetof(td.Height)}, {"MipLevels", unsafe.Offsetof(td.MipLevels)}, {"ArraySize", unsafe.Offsetof(td.ArraySize)},
			{"Format", unsafe.Offsetof(td.Format)}, {"SampleDesc", unsafe.Offsetof(td.SampleDesc)}, {"Usage", unsafe.Offsetof(td.Usage)}, {"BindFlags", unsafe.Offsetof(td.BindFlags)},
			{"CPUAccessFlags", unsafe.Offsetof(td.CPUAccessFlags)}, {"MiscFlags", unsafe.Offsetof(td.MiscFlags)}}},
		{"D3D11_MAPPED_SUBRESOURCE", unsafe.Sizeof(ms), []Field{{"pData", unsafe.Offsetof(ms.PData)}, {"RowPitch", unsafe.Offsetof(ms.RowPitch)}, {"DepthPitch", unsafe.Offsetof(ms.DepthPitch)}}},
		{"BITMAPINFOHEADER", unsafe.Sizeof(bi), []Field{
			{"biSize", unsafe.Offsetof(bi.BiSize)}, {"biWidth", unsafe.Offsetof(bi.BiWidth)}, {"biHeight", unsafe.Offsetof(bi.BiHeight)}, {"biPlanes", unsafe.Offsetof(bi.BiPlanes)},
			{"biBitCount", unsafe.Offsetof(bi.BiBitCount)}, {"biCompression", unsafe.Offsetof(bi.BiCompression)}, {"biSizeImage", unsafe.Offsetof(bi.BiSizeImage)}}},
		{"MFT_REGISTER_TYPE_INFO", unsafe.Sizeof(rt), []Field{{"guidMajorType", unsafe.Offsetof(rt.GuidMajorType)}, {"guidSubtype", unsafe.Offsetof(rt.GuidSubtype)}}},
		{"MFT_OUTPUT_STREAM_INFO", unsafe.Sizeof(si), []Field{{"dwFlags", unsafe.Offsetof(si.DwFlags)}, {"cbSize", unsafe.Offsetof(si.CbSize)}, {"cbAlignment", unsafe.Offsetof(si.CbAlignment)}}},
		{"MFT_OUTPUT_DATA_BUFFER", unsafe.Sizeof(ob), []Field{
			{"dwStreamID", unsafe.Offsetof(ob.DwStreamID)}, {"pSample", unsafe.Offsetof(ob.PSample)}, {"dwStatus", unsafe.Offsetof(ob.DwStatus)}, {"pEvents", unsafe.Offsetof(ob.PEvents)}}},
		{"VARIANT", unsafe.Sizeof(v), []Field{{"vt", unsafe.Offsetof(v.Vt)}, {"ulVal", unsafe.Offsetof(v.Val)}, {"boolVal", unsafe.Offsetof(v.Val)}}},
		{"EXCEPTION_RECORD", unsafe.Sizeof(er), []Field{
			{"ExceptionCode", unsafe.Offsetof(er.ExceptionCode)}, {"ExceptionFlags", unsafe.Offsetof(er.ExceptionFlags)},
			{"ExceptionRecord", unsafe.Offsetof(er.ExceptionRecord)}, {"ExceptionAddress", unsafe.Offsetof(er.ExceptionAddress)},
			{"NumberParameters", unsafe.Offsetof(er.NumberParameters)}, {"ExceptionInformation", unsafe.Offsetof(er.ExceptionInformation)}}},
		{"EXCEPTION_POINTERS", unsafe.Sizeof(ep), []Field{{"ExceptionRecord", unsafe.Offsetof(ep.ExceptionRecord)}, {"ContextRecord", unsafe.Offsetof(ep.ContextRecord)}}},
	}
}()
