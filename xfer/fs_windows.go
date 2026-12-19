// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package xfer

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinFS is the helper's FS on Windows. It runs INSIDE the helper, which the
// service started with the console user's own token, so every call below is
// checked by NTFS against that user. It is compiled here and has NOT run:
// it is tested on Windows by hand.
//
// The ONE call that takes a path is OpenDir (and Startup's
// own OpenDir), and OpenDir does not hand that path to the kernel:
// it walks it component by component (walk), never following a link. Everything after it is an NtCreateFile RELATIVE to the
// directory handle (one name component, the last component never followed
// where the rule says so), the stream relative to the part's FILE handle, the
// hash read through the handle that wrote the part (no write or delete
// sharing until the rename), the rename by that handle with the target
// relative to the directory handle (FileRenameInformationEx), the attributes
// and the delete by handle, and the listing by handle
// (GetFileInformationByHandleEx). A folder another local user swaps for a
// junction after it was opened changes nothing for any of them.
// TestWinFSTakesNoPathAfterOpenDir reads this file and holds that.
type WinFS struct{}

const (
	fileNamedStreams          = 0x00040000 // FILE_NAMED_STREAMS
	fileRenameInformationEx   = 65         // FILE_INFORMATION_CLASS FileRenameInformationEx
	fileFullDirInfo           = 14         // FILE_INFO_BY_HANDLE_CLASS FileFullDirectoryInfo
	fileFullDirRestartInfo    = 15         // FileFullDirectoryRestartInfo
	renameInfoMin             = 24         // sizeof(FILE_RENAME_INFORMATION) on x64
	fileFsFullSizeInformation = 7          // FS_INFORMATION_CLASS FileFsFullSizeInformation
)

var procNtQueryVolumeInformationFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryVolumeInformationFile")

func werr(err error) error {
	var st windows.NTStatus
	if errors.As(err, &st) {
		err = st.Errno()
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return ErrNotFound
	case errors.Is(err, windows.ERROR_ACCESS_DENIED), errors.Is(err, windows.ERROR_SHARING_VIOLATION):
		return ErrDenied
	case errors.Is(err, windows.ERROR_FILE_EXISTS), errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return ErrExists
	case errors.Is(err, windows.Errno(225)), errors.Is(err, windows.Errno(226)): // ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
		return ErrGone
	}
	return err
}

func (WinFS) Known(word string) (string, error) {
	id := map[string]*windows.KNOWNFOLDERID{KnownDownloads: windows.FOLDERID_Downloads,
		KnownDesktop: windows.FOLDERID_Desktop, KnownDocuments: windows.FOLDERID_Documents}[word]
	if id == nil {
		return "", ErrNotFound
	}
	p, err := windows.KnownFolderPath(id, 0) // for THIS process's token: the user's
	return p, werr(err)
}

// Startup: the user's and the common Startup folders, RESOLVED (the
// comparison is between resolved paths, never typed strings).
func (fs WinFS) Startup() []string {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Startup, windows.FOLDERID_CommonStartup} {
		p, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			continue
		}
		if d, err := fs.OpenDir(p); err == nil {
			if f, err := d.FinalPath(); err == nil {
				p = f
			}
			d.Close()
		}
		out = append(out, p)
	}
	return out
}

// OpenDir: the one open of a folder by its path (never by letting the
// kernel resolve that path). It walks the path itself (walk). The handle
// carries GENERIC_READ (measured on a test VM: a folder handle opened
// MAXIMUM_ALLOWED made every rename by handle with RootDirectory = that
// handle a sharing violation; GENERIC_READ or TRAVERSE|ADD_FILE|LIST_DIRECTORY
// did not). Relative creates under it are still checked by NTFS against the
// user's token on the folder (they worked with GENERIC_READ on the VM).
func (fs WinFS) OpenDir(path string) (Dir, error) {
	hops := 0
	h, err := fs.walk(path, &hops)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil || fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return nil, ErrNotFound
	}
	f, err := finalPath(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &winDir{h: h, path: strings.TrimRight(f, `\`)}, nil
}

// walk: the folder at path, opened GENERIC_READ, without the kernel
// ever following a name-surrogate reparse point (a junction, a symbolic
// link, or any other kind that names another object).
//
//   - The ROOT: a drive letter only when QueryDosDevice says it is a local
//     volume, a volume GUID only when GetDriveType says it is not remote. A
//     UNC path, a mapped drive, a SUBST or an unknown device is opened only
//     where it IS the user's own Folder Redirection: the path is one of this
//     user's known folders as KnownFolderPath gives it, or below one, and that
//     known folder's own path is the remote one (openByPath of that known
//     folder: the PC already contacts that server for the user). Otherwise
//     ErrRemote, and nothing was opened.
//   - Each COMPONENT: NtCreateFile relative to its parent with
//     FILE_OPEN_REPARSE_POINT (the link itself is opened, never its target),
//     then FileAttributeTagInfo by that handle. A reparse point that is not
//     a name surrogate (OneDrive's cloud files, dedup) names no other object
//     and is kept as opened. A junction or a symbolic link: its target read
//     from the local volume by FSCTL_GET_REPARSE_POINT (nothing goes on the
//     network), refused by linkTarget unless it names a local volume, and
//     then walked the same way from ITS root with the rest of the path, so a
//     chain of links is judged link by link (at most maxLinkHops). Any other
//     name surrogate is refused. Below a redirected share no link is followed
//     at all (ErrRemote): its target would be read on the server.
//
// No race opens a remote path: the kernel is never asked to follow a link,
// so a link swapped in by another local user after our check is opened as a
// link (and judged), never followed.
func (fs WinFS) walk(path string, hops *int) (windows.Handle, error) {
	root, kind, comps, err := splitWinPath(path)
	if err != nil {
		return 0, err
	}
	remote := !localRoot(root, kind)
	var cur windows.Handle
	curPath := joinWinPath(root, nil)
	if remote {
		base := fs.redirectedBase(path)
		if base == "" {
			return 0, ErrRemote
		}
		_, _, bc, err := splitWinPath(base)
		if err != nil || len(bc) > len(comps) {
			return 0, ErrRemote
		}
		if cur, err = openByPath(base); err != nil {
			return 0, err
		}
		curPath, comps = joinWinPath(root, comps[:len(bc)]), comps[len(bc):]
	} else if cur, err = openByPath(curPath); err != nil {
		return 0, err
	}
	for i, c := range comps {
		access := uint32(windows.FILE_READ_ATTRIBUTES)
		if i == len(comps)-1 {
			access = windows.GENERIC_READ
		}
		h, err := ntOpen(cur, c, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT, 0)
		windows.CloseHandle(cur)
		if err != nil {
			return 0, err
		}
		attrs, tag, err := attrTag(h)
		if err != nil {
			windows.CloseHandle(h)
			return 0, err
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isNameSurrogate(tag) {
			if remote {
				windows.CloseHandle(h)
				return 0, ErrRemote
			}
			if tag != reparseTagMountPoint && tag != reparseTagSymlink {
				windows.CloseHandle(h)
				return 0, ErrDenied
			}
			subst, rel, err := readLink(h)
			windows.CloseHandle(h)
			if err != nil {
				return 0, err
			}
			to, err := linkTarget(subst, rel, curPath)
			if err != nil {
				return 0, err
			}
			if *hops++; *hops > maxLinkHops {
				return 0, ErrNotFound
			}
			if rest := comps[i+1:]; len(rest) > 0 {
				to = strings.TrimRight(to, `\`) + `\` + strings.Join(rest, `\`)
			}
			return fs.walk(to, hops)
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			windows.CloseHandle(h)
			return 0, ErrNotFound
		}
		cur = h
		curPath = strings.TrimRight(curPath, `\`) + `\` + c
	}
	return cur, nil
}

// openByPath: the ONE open of a path string, and only of a root walk
// judged local ("X:\", "\\?\Volume{...}\": a volume's root is never a
// reparse point) or of the user's own redirected known folder.
func openByPath(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, werr(err)
	}
	return h, nil
}

// localRoot: QueryDosDevice for a drive letter (localDevice), GetDriveType
// for a volume GUID; a UNC root never.
func localRoot(root string, kind int) bool {
	switch kind {
	case rootDrive:
		name, _ := windows.UTF16PtrFromString(root)
		buf := make([]uint16, 1024)
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return false
		}
		return localDevice(windows.UTF16ToString(buf[:n]))
	case rootVolume:
		p, _ := windows.UTF16PtrFromString(root + `\`)
		switch windows.GetDriveType(p) {
		case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
			return true
		}
	}
	return false
}

// redirectedBase: the longest of this user's known folder paths (as
// KnownFolderPath gives them) that is itself NOT local and that path is or
// is below: the user's own Folder Redirection. "" when there is none.
func (WinFS) redirectedBase(path string) string {
	best := ""
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Downloads, windows.FOLDERID_Desktop,
		windows.FOLDERID_Documents, windows.FOLDERID_Startup, windows.FOLDERID_CommonStartup} {
		p, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			continue
		}
		root, kind, _, err := splitWinPath(p)
		if err != nil || localRoot(root, kind) || !under(path, p) || len(p) <= len(best) {
			continue
		}
		best = strings.TrimRight(p, `\`)
	}
	return best
}

// attrTag: FileAttributeTagInfo by handle (the attributes and the reparse
// tag of what the handle opened: with FILE_OPEN_REPARSE_POINT, the link).
func attrTag(h windows.Handle) (attrs, tag uint32, err error) {
	var b [8]byte
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, &b[0], uint32(len(b))); err != nil {
		return 0, 0, werr(err)
	}
	return binary.LittleEndian.Uint32(b[:]), binary.LittleEndian.Uint32(b[4:]), nil
}

// readLink: the substitute name of the junction or symbolic link opened
// (FILE_OPEN_REPARSE_POINT) as h, read from the local volume.
func readLink(h windows.Handle) (string, bool, error) {
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil {
		return "", false, werr(err)
	}
	_, subst, rel, ok := parseReparse(buf[:n])
	if !ok {
		return "", false, ErrDenied
	}
	return subst, rel, nil
}

// finalPath: GetFinalPathNameByHandle, "\\?\C:\x" -> "C:\x",
// "\\?\UNC\host\share\x" -> "\\host\share\x".
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", werr(err)
		}
		if int(n) < len(buf) {
			s := windows.UTF16ToString(buf[:n])
			switch {
			case strings.HasPrefix(s, `\\?\UNC\`):
				return `\\` + s[8:], nil
			case strings.HasPrefix(s, `\\?\`):
				return s[4:], nil
			}
			return s, nil
		}
		buf = make([]uint16, n+1)
	}
}

// ntOpen: NtCreateFile of name RELATIVE to root (a directory handle, or a
// file handle for ":stream:$DATA"). name is one component (CheckName: no
// backslash, no colon) or our own stream name.
func ntOpen(root windows.Handle, name string, access, share, disp, opts, attrs uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(*oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, oa, &iosb, nil, attrs, share, disp,
		opts|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return 0, werr(err)
	}
	return h, nil
}

type winDir struct {
	h    windows.Handle
	path string // final, no trailing backslash ("C:" for a root); for words only
}

func (d *winDir) FinalPath() (string, error) {
	if len(d.path) == 2 {
		return d.path + `\`, nil
	}
	return d.path, nil
}

func (d *winDir) Remote() bool {
	if strings.HasPrefix(d.path, `\\`) {
		return true
	}
	root, _ := windows.UTF16PtrFromString(d.path[:2] + `\`)
	return windows.GetDriveType(root) == windows.DRIVE_REMOTE
}

// FileSystem: the volume's name, or a word our rule refuses when the volume
// cannot hold an alternate data stream (no Mark of the Web).
func (d *winDir) FileSystem() string {
	var flags uint32
	name := make([]uint16, 64)
	if err := windows.GetVolumeInformationByHandle(d.h, nil, 0, nil, nil, &flags, &name[0], uint32(len(name))); err != nil {
		return "unknown"
	}
	if flags&fileNamedStreams == 0 {
		return "no-streams"
	}
	return windows.UTF16ToString(name)
}

// Free: the free space of the folder's volume, asked BY THE HANDLE
// (NtQueryVolumeInformationFile, FileFsFullSizeInformation). It used to
// ask GetDiskFreeSpaceEx by the folder's final path string, and a folder
// another local user renamed away and replaced with a symbolic link to a
// share after our walk would have been followed by that call. A courtesy
// check (a full disk), not a security decision. CallerAvailableAllocationUnits:
// what this user may use (quota applies).
func (d *winDir) Free() (uint64, uint64, error) {
	var b [32]byte // FILE_FS_FULL_SIZE_INFORMATION
	var iosb windows.IO_STATUS_BLOCK
	r, _, _ := procNtQueryVolumeInformationFile.Call(uintptr(d.h), uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), fileFsFullSizeInformation)
	if r != 0 {
		return 0, 0, werr(windows.NTStatus(r))
	}
	unit := uint64(binary.LittleEndian.Uint32(b[24:])) * uint64(binary.LittleEndian.Uint32(b[28:]))
	return binary.LittleEndian.Uint64(b[8:]) * unit, binary.LittleEndian.Uint64(b[0:]) * unit, nil
}

func (d *winDir) attrsOpen(name string) (windows.Handle, error) {
	return ntOpen(d.h, name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT, 0)
}

func (d *winDir) Exists(name string) bool {
	h, err := d.attrsOpen(name)
	if err != nil {
		return !errors.Is(err, ErrNotFound) // denied: something is there
	}
	windows.CloseHandle(h)
	return true
}

// RealName: the long name of what name resolves to in this folder.
func (d *winDir) RealName(name string) (string, error) {
	h, err := d.attrsOpen(name)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	f, err := finalPath(h)
	if err != nil {
		return "", err
	}
	return f[strings.LastIndexByte(f, '\\')+1:], nil
}

func fileID(h windows.Handle) (uint64, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return 0, werr(err)
	}
	return uint64(fi.VolumeSerialNumber)<<48 ^ uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow), nil
}

func (d *winDir) FileID(name string) (uint64, error) {
	// Never followed (a link planted under the name after our rename is
	// its own id, i.e. "removed", and is never opened through)
	h, err := ntOpen(d.h, name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	return fileID(h)
}

// CreateNew: relative, FILE_CREATE (an existing name, a planted link
// included, is a collision, never followed), hidden; shared for READ only, so
// nobody writes or deletes it between our hash and our rename.
func (d *winDir) CreateNew(name string) (PartFile, error) {
	h, err := ntOpen(d.h, name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_READ,
		windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, windows.FILE_ATTRIBUTE_HIDDEN)
	if err != nil {
		return nil, err
	}
	return &winPart{h: h, dir: d.h}, nil
}

// regular: the handle's file is neither a directory nor a reparse point.
func regular(h windows.Handle) (*windows.ByHandleFileInformation, bool) {
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return nil, false
	}
	return &fi, fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) == 0
}

func (d *winDir) OpenPart(name string, size int64) (PartFile, error) {
	h, err := ntOpen(d.h, name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_READ,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	fi, ok := regular(h)
	if !ok {
		windows.CloseHandle(h)
		return nil, ErrDenied
	}
	if int64(fi.FileSizeHigh)<<32|int64(fi.FileSizeLow) < size {
		windows.CloseHandle(h)
		return nil, ErrNotFound
	}
	if _, err := windows.Seek(h, size, 0); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if err := windows.SetEndOfFile(h); err != nil {
		windows.CloseHandle(h)
		return nil, werr(err)
	}
	return &winPart{h: h, dir: d.h}, nil
}

// OpenRead (a download): relative, and NEVER followed: opened with
// FILE_OPEN_REPARSE_POINT, so a symbolic link under the name (to a share or
// anywhere) is opened as the link and refused (denied), never resolved; any
// other reparse point is refused as before (a regular file only).
// Then the file opened must be THIS folder's entry of that name by its
// final path (a hard link or an 8.3 name of another file never hands it over).
func (d *winDir) OpenRead(name string) (ReadFile, int64, error) {
	h, err := ntOpen(d.h, name, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, 0, err
	}
	fi, ok := regular(h)
	if !ok {
		var tag uint32
		if fi != nil && fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_, tag, _ = attrTag(h)
		}
		windows.CloseHandle(h)
		if isNameSurrogate(tag) {
			return nil, 0, ErrDenied
		}
		return nil, 0, ErrNotFound
	}
	f, err := finalPath(h)
	want := d.path + `\` + name
	if err != nil || !strings.EqualFold(f, want) {
		windows.CloseHandle(h)
		return nil, 0, ErrDenied
	}
	return &winRead{h: h}, int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow), nil
}

// RemovePart: relative, never following a reparse point, only a regular
// file with our suffix.
func (d *winDir) RemovePart(name string) error {
	if !isPartName(name) {
		return ErrDenied
	}
	h, err := ntOpen(d.h, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if _, ok := regular(h); !ok {
		return ErrDenied
	}
	return deleteByHandle(h)
}

func deleteByHandle(h windows.Handle) error {
	del := uint32(1)
	return werr(windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4))
}

// List: by the directory handle (FileFullDirectoryInfo), never a path.
func (d *winDir) List(max int) ([]Entry, int, error) {
	buf := make([]byte, 64*1024)
	class := uint32(fileFullDirRestartInfo)
	var es []Entry
	more := 0
	for {
		err := windows.GetFileInformationByHandleEx(d.h, class, &buf[0], uint32(len(buf)))
		class = fileFullDirInfo
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return es, more, nil
			}
			return nil, 0, werr(err)
		}
		for o := 0; o+68 <= len(buf); {
			next := int(binary.LittleEndian.Uint32(buf[o:]))
			nl := int(binary.LittleEndian.Uint32(buf[o+60:]))
			if o+68+nl > len(buf) {
				break
			}
			u := make([]uint16, nl/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(buf[o+68+2*i:])
			}
			n := windows.UTF16ToString(u)
			if n != "." && n != ".." {
				if len(es) < max {
					attrs := binary.LittleEndian.Uint32(buf[o+56:])
					wt := int64(binary.LittleEndian.Uint64(buf[o+24:]))
					es = append(es, Entry{Name: n, Dir: attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
						Size:     int64(binary.LittleEndian.Uint64(buf[o+40:])),
						Modified: time.Unix(0, (wt-116444736000000000)*100)})
				} else {
					more++
				}
			}
			if next == 0 {
				break
			}
			o += next
		}
	}
}

func (d *winDir) Close() { windows.CloseHandle(d.h) }

// winPart: the part by its own handle, made in the directory handle dir.
type winPart struct {
	h   windows.Handle
	dir windows.Handle
}

func (w *winPart) WriteAt(b []byte, off int64) (int, error) {
	var n uint32
	ov := overlappedAt(off)
	err := windows.WriteFile(w.h, b, &n, ov)
	return int(n), werr(err)
}

func (w *winPart) ReadAt(b []byte, off int64) (int, error) { return readAt(w.h, b, off) }

func (w *winPart) FinalPath() (string, error) { return finalPath(w.h) }

// WriteStream: the stream opened RELATIVE to the part's file handle
// (":Zone.Identifier:$DATA"), never a path. FILE_SHARE_DELETE (measured
// on a test VM): the part is held with DELETE access and NTFS checks delete sharing
// across all streams of a file, so a stream opened without it was a sharing
// violation and every upload ended no_mark_of_the_web. HasStream the same.
func (w *winPart) WriteStream(stream string, data []byte) error {
	h, err := ntOpen(w.h, ":"+stream+":$DATA", windows.GENERIC_WRITE, windows.FILE_SHARE_DELETE, windows.FILE_OVERWRITE_IF, windows.FILE_NON_DIRECTORY_FILE, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var n uint32
	if err := windows.WriteFile(h, data, &n, nil); err != nil || int(n) != len(data) {
		return ErrDenied
	}
	return nil
}

func (w *winPart) HasStream(stream string) bool {
	h, err := ntOpen(w.h, ":"+stream+":$DATA", windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, 0)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

// Rename by the part's handle: FILE_RENAME_INFORMATION with RootDirectory =
// the directory handle and the bare name; REPLACE_IF_EXISTS only with
// the signed Replace. FileRenameInformationEx first; the older class where a
// Windows does not know it (before 10 1709): the same layout, the first
// field a BOOLEAN.
func (w *winPart) Rename(to string, replace bool) error {
	u, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	u = u[:len(u)-1]
	const off = 20 // Flags(4) pad(4) RootDirectory(8) FileNameLength(4)
	// At least sizeof(FILE_RENAME_INFORMATION), 24 on x64, or a
	// one-character name is STATUS_INFO_LENGTH_MISMATCH
	buf := make([]byte, max(renameInfoMin, off+2*len(u)))
	var flags uint32
	if replace {
		flags = windows.FILE_RENAME_REPLACE_IF_EXISTS
	}
	binary.LittleEndian.PutUint32(buf[0:], flags)
	binary.LittleEndian.PutUint64(buf[8:], uint64(w.dir))
	binary.LittleEndian.PutUint32(buf[16:], uint32(2*len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(buf[off+2*i:], c)
	}
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(w.h, &iosb, &buf[0], uint32(len(buf)), fileRenameInformationEx)
	if errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) {
		buf[0], buf[1], buf[2], buf[3] = 0, 0, 0, 0
		if replace {
			buf[0] = 1
		}
		err = windows.NtSetInformationFile(w.h, &iosb, &buf[0], uint32(len(buf)), windows.FileRenameInformation)
	}
	if err != nil {
		return werr(err)
	}
	return nil
}

// ClearHidden: FILE_BASIC_INFO by handle (times 0 = unchanged).
func (w *winPart) ClearHidden() error {
	var b [40]byte
	binary.LittleEndian.PutUint32(b[32:], windows.FILE_ATTRIBUTE_NORMAL)
	return werr(windows.SetFileInformationByHandle(w.h, windows.FileBasicInfo, &b[0], uint32(len(b))))
}

func (w *winPart) Delete() error { return deleteByHandle(w.h) }

func (w *winPart) ID() uint64 { id, _ := fileID(w.h); return id }

func (w *winPart) Close() error { return windows.CloseHandle(w.h) }

type winRead struct{ h windows.Handle }

func (r *winRead) ReadAt(b []byte, off int64) (int, error) { return readAt(r.h, b, off) }
func (r *winRead) Close() error                            { return windows.CloseHandle(r.h) }

func overlappedAt(off int64) *windows.Overlapped {
	return &windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
}

// readAt: a positioned read on a synchronous handle; io.EOF at the end.
func readAt(h windows.Handle, b []byte, off int64) (int, error) {
	total := 0
	for total < len(b) {
		var n uint32
		err := windows.ReadFile(h, b[total:], &n, overlappedAt(off+int64(total)))
		if errors.Is(err, windows.ERROR_HANDLE_EOF) || (err == nil && n == 0) {
			return total, io.EOF
		}
		if err != nil {
			return total, werr(err)
		}
		total += int(n)
	}
	return total, nil
}

// PlatformFS: the helper's file system on Windows.
func PlatformFS() FS { return WinFS{} }
