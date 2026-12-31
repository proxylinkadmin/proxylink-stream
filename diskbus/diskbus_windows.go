// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

// Package diskbus says how the disk under an open file or folder is connected. It stands apart
// from xfer because it opens something by name, which xfer does in one place only: the volume
// Windows names for the handle, never a path somebody else can choose, and with no access to it.
package diskbus

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// USB: BusTypeUsb of STORAGE_BUS_TYPE (winioctl.h).
const USB = 7

// descriptor: the head of STORAGE_DEVICE_DESCRIPTOR.
type descriptor struct {
	Version, Size                                           uint32
	DeviceType, DeviceTypeModifier, Removable, Queueing     byte
	VendorAt, ProductAt, RevisionAt, SerialAt, Bus, RawSize uint32
}

// Of: STORAGE_DEVICE_DESCRIPTOR.BusType. An error for what is no disk of Windows': a network
// drive, or a cloud service's drive without a volume GUID.
func Of(h windows.Handle) (uint32, error) {
	const volumeNameGUID = 1
	name := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &name[0], uint32(len(name)), volumeNameGUID)
	if err != nil {
		return 0, err
	}
	if int(n) >= len(name) {
		return 0, windows.ERROR_INSUFFICIENT_BUFFER
	}
	guid, _, ok := strings.Cut(windows.UTF16ToString(name[:n]), "}")
	if !ok || !strings.HasPrefix(guid, `\\?\Volume{`) {
		return 0, windows.ERROR_NOT_SUPPORTED
	}
	p, err := windows.UTF16PtrFromString(guid + "}") // no backslash: the volume, not its root folder
	if err != nil {
		return 0, err
	}
	v, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(v)
	const ioctlStorageQueryProperty = 0x2d1400
	var query [3]uint32 // STORAGE_PROPERTY_QUERY: StorageDeviceProperty (0), PropertyStandardQuery (0)
	var out [128]uint64 // aligned; the names behind the descriptor may be cut off
	var got uint32
	if err := windows.DeviceIoControl(v, ioctlStorageQueryProperty, (*byte)(unsafe.Pointer(&query[0])), uint32(unsafe.Sizeof(query)),
		(*byte)(unsafe.Pointer(&out[0])), uint32(unsafe.Sizeof(out)), &got, nil); err != nil {
		return 0, err
	}
	d := (*descriptor)(unsafe.Pointer(&out[0]))
	if got < uint32(unsafe.Offsetof(d.Bus)+unsafe.Sizeof(d.Bus)) {
		return 0, windows.ERROR_INVALID_DATA
	}
	return d.Bus, nil
}
