// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package xfer

import (
	"encoding/binary"
	"errors"
	"strings"

	"golang.org/x/sys/windows"
)

// The file half of a rename or a delete on Windows (act.go decides, this file
// does). As in fs_windows.go: after the walk to the folder everything is relative
// to its handle or done by the item's own handle, and no name is ever followed.
// Nothing is opened by id, and nothing is renamed or deleted by a path.

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// PlatformActFS: what `streamer.exe files-action` works with.
func PlatformActFS() ActFS { return WinFS{} }

// OpenAct: OpenDir's walk; hold: the folder itself does not share delete.
func (fs WinFS) OpenAct(path string, hold bool) (ActDir, error) {
	share := uint32(shareAll)
	if hold {
		share &^= windows.FILE_SHARE_DELETE
	}
	hops := 0
	h, err := fs.walk(path, &hops, share)
	if err != nil {
		return nil, err
	}
	d, err := asDir(h)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (WinFS) OwnSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// OpenItem. NO_RECALL: this handle never reads a file's data, so a file whose data
// is not on this disk stays as it is in a rename and a permanent delete.
// For the bin Windows fetches it all the same, at this very open, because of the read
// access; it must be here anyway to go to the bin. One that takes
// longer than recycleBy is not deleted. Not for a folder: this handle
// lists it (Empty), and what a sync engine has not filled in yet must not look empty.
func (d *winDir) OpenItem(name string, use ItemUse, folder bool) (Item, error) {
	access := uint32(windows.DELETE | windows.FILE_READ_ATTRIBUTES)
	switch {
	case use == UseHold:
		access = windows.GENERIC_READ
	case use == UseErase && folder:
		access |= windows.FILE_LIST_DIRECTORY
	}
	opts := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_OPEN_NO_RECALL)
	if folder {
		opts = windows.FILE_OPEN_REPARSE_POINT
	}
	h, err := ntOpen(d.h, name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, opts, 0)
	if err != nil {
		return nil, err
	}
	return &winItem{h: h, dir: d.h}, nil
}

func (d *winDir) Look(name string) (Look, error) {
	h, err := d.attrsOpen(name)
	if err != nil {
		return Look{}, err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return Look{}, werr(err)
	}
	p, err := finalPath(h)
	if err != nil {
		return Look{}, err
	}
	return Look{RealName: lastPart(p), High: fi.FileIndexHigh, Low: fi.FileIndexLow}, nil
}

// winItem: the item by its own handle, opened in the directory handle dir.
type winItem struct {
	h, dir windows.Handle
	closed bool
}

func (i *winItem) Info() (ItemInfo, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(i.h, &fi); err != nil {
		return ItemInfo{}, werr(err)
	}
	attrs, tag, err := attrTag(i.h)
	if err != nil {
		return ItemInfo{}, err
	}
	return ItemInfo{
		Folder:  attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		Link:    childKind(attrs, tag) == ChildLink,
		Volume:  fi.VolumeSerialNumber,
		High:    fi.FileIndexHigh,
		Low:     fi.FileIndexLow,
		Size:    uint64(fi.FileSizeHigh)<<32 | uint64(fi.FileSizeLow),
		Written: uint64(fi.LastWriteTime.HighDateTime)<<32 | uint64(fi.LastWriteTime.LowDateTime),
	}, nil
}

func (i *winItem) Path() (string, error) { return finalPath(i.h) }

// Pending: FILE_STANDARD_INFO's DeletePending.
func (i *winItem) Pending() (bool, error) {
	b := aligned(24) // AllocationSize(8) EndOfFile(8) NumberOfLinks(4) DeletePending(1) Directory(1)
	if err := windows.GetFileInformationByHandleEx(i.h, windows.FileStandardInfo, &b[0], uint32(len(b))); err != nil {
		return false, werr(err)
	}
	return b[20] != 0, nil
}

// Empty: the folder's own listing, by the handle: anything but "." and "..",
// hidden or not, is something. A folder of a sync engine that is still to be filled
// in is not known to be empty: when the engine cannot be reached Windows shows it as
// empty, with no error, and only the attribute says so (unfilled).
// Where Windows does not show placeholders as they are, nothing is known either.
func (i *winItem) Empty() (bool, error) {
	buf := aligned(64 * 1024)
	class := uint32(fileFullDirRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(i.h, class, &buf[0], uint32(len(buf)))
		class = fileFullDirInfo
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			var attrs uint32
			var aerr error
			seen := exposed(func() { attrs, _, aerr = attrTag(i.h) })
			return seen && !unfilled(attrs), aerr
		}
		if err != nil {
			return false, werr(err)
		}
		for o := 0; o+68 <= len(buf); {
			next, nl := int(binary.LittleEndian.Uint32(buf[o:])), int(binary.LittleEndian.Uint32(buf[o+60:]))
			if n := entryName(buf, o+68, nl); n != "." && n != ".." {
				return false, nil
			}
			if next == 0 {
				break
			}
			o += next
		}
	}
}

// entryName: the n bytes of UTF-16 at off of a directory listing.
func entryName(buf []byte, off, n int) string {
	if n < 0 || off+n > len(buf) {
		return ""
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(buf[off+2*i:])
	}
	return windows.UTF16ToString(u)
}

// Rename (rules 20 and 22): by this handle, to the bare name in the folder's
// handle, and with no flag at all: Windows never replaces anything for us. Only
// its two codes that prove a refusal are told apart.
func (i *winItem) Rename(to string) error {
	u, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	u = u[:len(u)-1]
	const off = 20                                   // Flags(4) pad(4) RootDirectory(8) FileNameLength(4)
	buf := aligned(max(renameInfoMin, off+2*len(u))) // it holds a handle
	binary.LittleEndian.PutUint64(buf[8:], uint64(i.dir))
	binary.LittleEndian.PutUint32(buf[16:], uint32(2*len(u)))
	for k, c := range u {
		binary.LittleEndian.PutUint16(buf[off+2*k:], c)
	}
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(i.h, &iosb, &buf[0], uint32(len(buf)), fileRenameInformationEx)
	if errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) ||
		errors.Is(err, windows.STATUS_INVALID_PARAMETER) { // what exFAT and FAT32 say of the newer class
		err = windows.NtSetInformationFile(i.h, &iosb, &buf[0], uint32(len(buf)), windows.FileRenameInformation)
	}
	switch {
	case errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION):
		return ErrExists
	case errors.Is(err, windows.STATUS_ACCESS_DENIED):
		return ErrDenied
	}
	return err
}

// Erase: the disposition by this handle; a folder that is not empty is
// refused by the file system itself.
func (i *winItem) Erase() error { return deleteByHandle(i.h) }

func (i *winItem) Close() {
	if !i.closed {
		i.closed = true
		windows.CloseHandle(i.h)
	}
}

// ---- the drives (drives.go) ---------------------------------------------------

// Drives: the letters and their kinds. No drive is read. First of all the error
// boxes go off, for the whole process and not for one thread: Go moves work
// between threads.
func (WinFS) Drives() ([]Drive, error) {
	windows.SetErrorMode(windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS) | windows.SEM_FAILCRITICALERRORS)
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	var out []Drive
	for l := 0; l < 26; l++ {
		if mask&(1<<l) == 0 {
			continue
		}
		dev := string(rune('A'+l)) + ":"
		p, _ := windows.UTF16PtrFromString(dev)
		buf := make([]uint16, 1024)
		if n, err := windows.QueryDosDevice(p, &buf[0], uint32(len(buf))); err != nil || n == 0 ||
			strings.HasPrefix(windows.UTF16ToString(buf), `\??\`) {
			continue // SUBST: a name for a folder, which the walk refuses
		}
		root, _ := windows.UTF16PtrFromString(dev + `\`)
		kind := ""
		switch windows.GetDriveType(root) {
		case windows.DRIVE_FIXED, windows.DRIVE_RAMDISK:
			kind = DriveFixed
		case windows.DRIVE_REMOVABLE:
			kind = DriveRemovable
		case windows.DRIVE_CDROM:
			kind = DriveOptical
		case windows.DRIVE_REMOTE:
			kind = DriveNetwork
		default:
			continue
		}
		out = append(out, Drive{Root: dev + `\`, Kind: kind})
	}
	return out, nil
}

// fveLocked: FVE_E_LOCKED_VOLUME, a BitLocker drive nobody has unlocked.
const fveLocked = windows.Errno(0x80310000)

func (WinFS) AskDrive(root string) (i DriveInfo) {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return i
	}
	var label [windows.MAX_PATH + 1]uint16
	switch err := windows.GetVolumeInformation(p, &label[0], uint32(len(label)), nil, nil, nil, nil, 0); {
	case errors.Is(err, windows.ERROR_NOT_READY):
		i.Unavailable = driveEmpty
		return i
	case errors.Is(err, fveLocked):
		i.Unavailable = driveLocked
		return i
	case err != nil:
		return i
	}
	i.Label = windows.UTF16ToString(label[:])
	i.Known = windows.GetDiskFreeSpaceEx(p, &i.Free, &i.Size, nil) == nil
	return i
}
