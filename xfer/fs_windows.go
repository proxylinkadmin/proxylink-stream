// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package xfer

import (
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/diskbus"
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
	fileIDBothDirInfo         = 10         // FILE_INFO_BY_HANDLE_CLASS FileIdBothDirectoryInfo
	fileIDBothDirRestartInfo  = 11         // FileIdBothDirectoryRestartInfo
	fileFullDirInfo           = 14         // FileFullDirectoryInfo
	fileFullDirRestartInfo    = 15         // FileFullDirectoryRestartInfo
	renameInfoMin             = 24         // sizeof(FILE_RENAME_INFORMATION) on x64
	fileFsFullSizeInformation = 7          // FS_INFORMATION_CLASS FileFsFullSizeInformation
)

var procNtQueryVolumeInformationFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryVolumeInformationFile")

// RtlSetThreadPlaceholderCompatibilityMode (measured on
// Windows 11): by default Windows DISGUISES cloud placeholders (OneDrive's) for a
// program that did not ask: no FILE_ATTRIBUTE_REPARSE_POINT and no tag, in a
// directory listing and in FileAttributeTagInfo alike, so "y" was never set.
// The tag queries below expose placeholders on THEIR OWN thread only, for the
// one query, and put the thread's mode back; nothing else of the helper
// (opens, reads, downloads) changes how it sees a placeholder.
var procRtlSetThreadPlaceholderCompatibilityMode = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlSetThreadPlaceholderCompatibilityMode")

const phcmExposePlaceholders = 2 // PHCM_EXPOSE_PLACEHOLDERS

// exposed runs f on a locked OS thread whose placeholder mode is EXPOSE, then
// restores the thread's mode. Where the call does not exist (before Windows 10
// 1803, which had no disguise) f runs as is and the answer is true. Where the
// SET is refused (phcmRefused: PHCM_ERROR_INVALID_PARAMETER, PHCM_ERROR_NO_TEB)
// f still runs, DISGUISED, and the answer is false: what f read says nothing
// about cloud tags, and nothing is restored
// (nothing was set).
func exposed(f func()) bool {
	if procRtlSetThreadPlaceholderCompatibilityMode.Find() != nil {
		f()
		return true
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	prev, _, _ := procRtlSetThreadPlaceholderCompatibilityMode.Call(phcmExposePlaceholders)
	if phcmRefused(prev) {
		f()
		return false
	}
	defer procRtlSetThreadPlaceholderCompatibilityMode.Call(uintptr(int8(prev)))
	f()
	return true
}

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
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return ErrDenied
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION): // word 41: in_use, on every verb
		return ErrInUse
	case errors.Is(err, windows.ERROR_DIR_NOT_EMPTY):
		return ErrNotEmpty
	case errors.Is(err, windows.ERROR_FILE_EXISTS), errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return ErrExists
	case errors.Is(err, windows.Errno(225)), errors.Is(err, windows.Errno(226)): // ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
		return ErrGone
	}
	return err
}

func (WinFS) Known(word string) (string, error) {
	id := map[string]*windows.KNOWNFOLDERID{KnownDownloads: windows.FOLDERID_Downloads,
		KnownDesktop: windows.FOLDERID_Desktop, KnownDocuments: windows.FOLDERID_Documents,
		knownProfile: windows.FOLDERID_Profile, knownRoamingData: windows.FOLDERID_RoamingAppData,
		knownLocalData: windows.FOLDERID_LocalAppData, knownLocalLowData: windows.FOLDERID_LocalAppDataLow}[word]
	if id == nil {
		return "", ErrNotFound
	}
	flag := uint32(0)
	if word == KnownDocuments {
		flag = windows.KF_FLAG_DONT_VERIFY // PowerShell's folders are protected below it, also while it is missing
	}
	p, err := windows.KnownFolderPath(id, flag) // for THIS process's token: the user's
	return p, werr(err)
}

// Startup: the user's and the common Startup folders, as Windows names them and RESOLVED
// (the comparison is between resolved paths, never typed strings). DONT_VERIFY: with
// flag 0 Windows gives an error for a folder that is not on the disk, and one that is
// missing from this list could be made by a rename. whereIs says where such a
// folder would be.
func (fs WinFS) Startup() []string {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Startup, windows.FOLDERID_CommonStartup} {
		p, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY)
		if err != nil || p == "" {
			continue
		}
		out = append(out, fs.asNamedAndReal(p)...)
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
	h, err := fs.walk(path, &hops, shareAll)
	if err != nil {
		return nil, err
	}
	d, err := asDir(h)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// asDir: the folder walk opened; h is its or closed.
func asDir(h windows.Handle) (*winDir, error) {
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
//   - The ROOT: a drive letter only when Windows says it is a local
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
//
// No open here carries NO_RECALL: a folder has no data to fetch, and one that a
// sync engine has not filled in yet must be filled in when we look inside.
//
// share: how the handle of the folder itself is shared (a volume's root and a
// redirected folder's always for everything).
func (fs WinFS) walk(path string, hops *int, share uint32) (windows.Handle, error) {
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
		access, sh := uint32(windows.FILE_READ_ATTRIBUTES), uint32(shareAll)
		if i == len(comps)-1 {
			access = windows.GENERIC_READ
			sh = share
		}
		h, err := ntOpen(cur, c, access, sh,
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
			return fs.walk(to, hops, share)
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
	if errors.Is(err, windows.ERROR_NOT_READY) {
		return 0, ErrNoMedium // only here: further in, a drive that stops answering says nothing about a name
	}
	if err != nil {
		return 0, werr(err)
	}
	return h, nil
}

// localRoot: what a drive letter stands for (deviceOf, localDevice), GetDriveType
// for a volume GUID; a UNC root never.
func localRoot(root string, kind int) bool {
	switch kind {
	case rootDrive:
		dev, err := deviceOf(root)
		return err == nil && localDevice(dev)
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
		p, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY) // as Known and Startup name them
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

// aligned: n bytes that begin at a multiple of 8, as Windows wants them for what it
// writes structures into. A []byte of ours may lie on the stack at any address: then a
// folder's listing says "invalid access to memory location", or not, after any change
// of the function around it.
func aligned(n int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&make([]uint64, (n+7)/8)[0])), n)
}

// attrTag: FileAttributeTagInfo by handle (the attributes and the reparse
// tag of what the handle opened: with FILE_OPEN_REPARSE_POINT, the link).
// exFAT and FAT32 know no reparse points and answer that question with "the
// parameter is incorrect": there the same handle's plain
// attributes say it, and one that calls itself a reparse point all the same is
// still refused.
func attrTag(h windows.Handle) (attrs, tag uint32, err error) {
	b := aligned(8)
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, &b[0], uint32(len(b))); err != nil {
		var fi windows.ByHandleFileInformation
		if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) || windows.GetFileInformationByHandle(h, &fi) != nil ||
			fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return 0, 0, werr(err)
		}
		return fi.FileAttributes, 0, nil
	}
	return binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:]), nil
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
	// blind: the last List ran with placeholders disguised (exposed answered
	// false), so no entry of it could carry "y".
	blind bool
	// away: the last List saw that this folder's own list is not here (unfilled).
	away bool
}

func (d *winDir) FinalPath() (string, error) {
	if len(d.path) == 2 {
		return d.path + `\`, nil
	}
	return d.path, nil
}

func (d *winDir) Remote() bool {
	return d.driveType() == windows.DRIVE_REMOTE
}

func (d *winDir) Removable() bool {
	return d.driveType() == windows.DRIVE_REMOVABLE
}

// USB: asked of the volume this handle is on, not of a drive letter: a disk can be mounted in a
// folder of another one. A drive that is no disk of Windows' (a cloud service's) has no volume
// GUID or no such answer, and that is a no.
func (d *winDir) USB() bool {
	bus, err := diskbus.Of(d.h)
	return err == nil && bus == diskbus.USB
}

func (d *winDir) driveType() uint32 {
	if strings.HasPrefix(d.path, `\\`) {
		return windows.DRIVE_REMOTE
	}
	root, _ := windows.UTF16PtrFromString(d.path[:2] + `\`)
	return windows.GetDriveType(root)
}

// FileSystem: the volume's name. A volume that cannot hold an alternate data stream (no Mark
// of the Web) is "no-streams", whatever it calls itself, but for the three that never
// can: those are told apart by their names (markOn).
func (d *winDir) FileSystem() string {
	var flags uint32
	name := make([]uint16, 64)
	if err := windows.GetVolumeInformationByHandle(d.h, nil, 0, nil, nil, &flags, &name[0], uint32(len(name))); err != nil {
		return "unknown"
	}
	fs := windows.UTF16ToString(name)
	if flags&fileNamedStreams == 0 && fs != "FAT" && fs != "FAT32" && fs != "exFAT" {
		return "no-streams"
	}
	return fs
}

// Free: the free space of the folder's volume, asked BY THE HANDLE
// (NtQueryVolumeInformationFile, FileFsFullSizeInformation). It used to
// ask GetDiskFreeSpaceEx by the folder's final path string, and a folder
// another local user renamed away and replaced with a symbolic link to a
// share after our walk would have been followed by that call. A courtesy
// check (a full disk), not a security decision. CallerAvailableAllocationUnits:
// what this user may use (quota applies).
func (d *winDir) Free() (uint64, uint64, error) {
	b := aligned(32) // FILE_FS_FULL_SIZE_INFORMATION
	var iosb windows.IO_STATUS_BLOCK
	r, _, _ := procNtQueryVolumeInformationFile.Call(uintptr(d.h), uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), fileFsFullSizeInformation)
	if r != 0 {
		return 0, 0, werr(windows.NTStatus(r))
	}
	unit := uint64(binary.LittleEndian.Uint32(b[24:])) * uint64(binary.LittleEndian.Uint32(b[28:]))
	return binary.LittleEndian.Uint64(b[8:]) * unit, binary.LittleEndian.Uint64(b[0:]) * unit, nil
}

// attrsOpen: the open of the list and of every look (ReadItem, Look, Exists, RealName,
// OpenChild's first): attributes only, the link itself, and NO_RECALL: a list of
// online-only files must not make the PC fetch one.
func (d *winDir) attrsOpen(name string) (windows.Handle, error) {
	return ntOpen(d.h, name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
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

// fileID: the raw 64-bit id, WITHOUT the volume (the number a list carries and
// a transfer signs is this one, by ItemFileID, which gives 0 off NTFS). The
// upload's look after its rename compares two ids of one folder, so one volume.
func fileID(h windows.Handle) (uint64, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return 0, werr(err)
	}
	return rawFileID(fi.FileIndexHigh, fi.FileIndexLow), nil
}

func (d *winDir) FileID(name string) (uint64, error) {
	// Never followed (a link planted under the name after our rename is
	// its own id, i.e. "removed", and is never opened through)
	h, err := ntOpen(d.h, name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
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
		return nil, createErr(err)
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
	if !ok || fi.NumberOfLinks != 1 {
		// a part with a second name (a hard link) is another file too: never
		// resumed into, so bytes written by us never land under a name we did
		// not make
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

// OpenRead (a download): relative, a file with exactly one name (no hard
// link), and NEVER followed: opened with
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
	if fi.NumberOfLinks != 1 {
		// a file with a second name elsewhere (a hard link) is refused like a
		// link: what is read is then not only this folder's entry
		windows.CloseHandle(h)
		return nil, 0, ErrDenied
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
		windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if _, ok := regular(h); !ok {
		return ErrDenied
	}
	return deleteByHandle(h)
}

func deleteByHandle(h windows.Handle) error { return setDelete(h, 1) }

// setDelete: the file's delete mark, 1 or 0. Marked, it is gone when its last handle closes.
func setDelete(h windows.Handle, del uint32) error {
	return werr(windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4))
}

// List: by the directory handle (FileIdBothDirectoryInfo, whose id is the one
// GetFileInformationByHandle gives; a file system that does not
// know it is listed by FileFullDirectoryInfo, without ids), never a path.
func (d *winDir) List(max int) (es []Entry, more int, err error) {
	d.blind = !exposed(func() {
		es, more, err = d.list(max)
		attrs, _, aerr := attrTag(d.h) // after the look inside, which makes Windows fetch the list
		d.away = aerr != nil || unfilled(attrs)
	})
	return
}

// SyncedUnknown: the last List could not see cloud tags.
func (d *winDir) SyncedUnknown() bool { return d.blind }

// Erase: relative, the entry itself (a link is opened as the link), by its own handle.
func (d *winDir) Erase(name string) error {
	h, err := ntOpen(d.h, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, shareAll, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_NO_RECALL, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return deleteByHandle(h)
}

func (d *winDir) Unfilled() bool { return d.away }

// Volume: by the folder's handle, never by a letter.
func (d *winDir) Volume() uint32 {
	var serial uint32
	if windows.GetVolumeInformationByHandle(d.h, nil, 0, &serial, nil, nil, nil, 0) != nil {
		return 0
	}
	return serial
}

func (d *winDir) list(max int) ([]Entry, int, error) {
	buf := aligned(64 * 1024)
	class, next, name := uint32(fileIDBothDirRestartInfo), uint32(fileIDBothDirInfo), 104 // where FileName begins
	fs := d.FileSystem()
	var es []Entry
	more := 0
	for {
		err := windows.GetFileInformationByHandleEx(d.h, class, &buf[0], uint32(len(buf)))
		first := class == fileIDBothDirRestartInfo
		class = next
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return es, more, nil
			}
			if first {
				class, next, name = fileFullDirRestartInfo, fileFullDirInfo, 68
				continue
			}
			return nil, 0, werr(err)
		}
		for o := 0; o+name <= len(buf); {
			next := int(binary.LittleEndian.Uint32(buf[o:]))
			nl := int(binary.LittleEndian.Uint32(buf[o+60:]))
			if o+name+nl > len(buf) {
				break
			}
			n := entryName(buf, o+name, nl)
			if n != "." && n != ".." {
				if len(es) < max {
					attrs := binary.LittleEndian.Uint32(buf[o+56:])
					wt := int64(binary.LittleEndian.Uint64(buf[o+24:]))
					e := Entry{Name: n, Dir: attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
						Size:     int64(binary.LittleEndian.Uint64(buf[o+40:])),
						Modified: fromWinTime(uint64(wt)),
						Link:     listedLink(attrs, binary.LittleEndian.Uint32(buf[o+64:])),
						Cloud:    attrs&recallAttrs != 0,
						Synced:   listedSynced(attrs, binary.LittleEndian.Uint32(buf[o+64:]))}
					if !e.Dir && wt > 0 {
						e.Written = decimal(uint64(wt))
					}
					if name == 104 {
						e.ID = decimal(ItemFileID(fs, binary.LittleEndian.Uint32(buf[o+100:]), binary.LittleEndian.Uint32(buf[o+96:])))
					}
					es = append(es, e)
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

// ReadItem: by the entry's own handle, which NTFS keeps up to date.
func (d *winDir) ReadItem(name string) (ItemInfo, error) {
	h, err := d.attrsOpen(name)
	if err != nil {
		return ItemInfo{}, err
	}
	defer windows.CloseHandle(h)
	return (&winItem{h: h}).Info()
}

func (d *winDir) Close() { windows.CloseHandle(d.h) }

// Synced: the tag of THIS handle (FileAttributeTagInfo,
// never a path), of the cloud-files family. A failed read answers true, and
// so does a read made while placeholders could not be exposed (a
// disguised handle shows no tag, which is "not known", never "not synced").
func (d *winDir) Synced() bool {
	var attrs, tag uint32
	var err error
	seen := exposed(func() { attrs, tag, err = attrTag(d.h) })
	if err != nil || !seen {
		return true
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isCloudTag(tag)
}

// listedSynced ("y"): an entry whose listed tag (EaSize, as
// listedLink) is of the cloud-files family. A tag of 0 says nothing here:
// such an entry is already "k" (listedLink, fail closed).
func listedSynced(attrs, tag uint32) bool {
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isCloudTag(tag)
}

// recallAttrs ("c"): the data is not on this disk; reading it (a
// file) or listing it (a folder) makes Windows fetch it.
const recallAttrs = windows.FILE_ATTRIBUTE_RECALL_ON_OPEN | windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | windows.FILE_ATTRIBUTE_OFFLINE

// unfilled: the attributes of a folder BY ITS HANDLE say that its list is not on this
// PC. RECALL_ON_DATA_ACCESS says it alone. OFFLINE does not: every program may set it on
// an ordinary folder. Nor does RECALL_ON_OPEN: the same bit is FILE_ATTRIBUTE_EA, "has
// extended attributes" (Windows 11 did not show it for such a folder by this call).
// Those two count only on a reparse point, which every sync engine's
// and archive's folder is.
func unfilled(attrs uint32) bool {
	return attrs&windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS != 0 ||
		attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && attrs&recallAttrs != 0
}

// listedLink ("k", OpenChild's predicate): a reparse point whose tag (the
// directory entry's EaSize field holds it when FILE_ATTRIBUTE_REPARSE_POINT
// is set: the tag the Win32 find calls hand out as dwReserved0) is a name surrogate. A
// reparse point with no tag said is taken as a link (fail closed: a page walk
// does not descend into it). NOT measured on Windows yet (the test VM rows).
func listedLink(attrs, tag uint32) bool {
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && (tag == 0 || isNameSurrogate(tag))
}

// OpenChild: the entry name, relative to this handle,
// never followed. First by its attributes only (a file another program holds
// open still answers), then, for a folder, again with GENERIC_READ and the
// reparse point still not followed, the tag asked again on THAT handle (a
// swap between the two opens is seen as a link, never followed).
func (d *winDir) OpenChild(name string) (Dir, Child, error) {
	h, err := d.attrsOpen(name)
	if err != nil {
		return nil, Child{}, err
	}
	attrs, tag, err := attrTag(h)
	windows.CloseHandle(h)
	if err != nil {
		return nil, Child{}, err
	}
	if kind := childKind(attrs, tag); kind != ChildFolder {
		return nil, Child{Kind: kind}, nil
	}
	h, err = ntOpen(d.h, name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, Child{}, err
	}
	if attrs, tag, err = attrTag(h); err != nil || childKind(attrs, tag) != ChildFolder {
		windows.CloseHandle(h)
		if err != nil {
			return nil, Child{}, err
		}
		return nil, Child{Kind: childKind(attrs, tag)}, nil
	}
	f, err := finalPath(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, Child{}, err
	}
	f = strings.TrimRight(f, `\`)
	return &winDir{h: h, path: f}, Child{Kind: ChildFolder, RealName: f[strings.LastIndexByte(f, '\\')+1:]}, nil
}

// childKind: the ONE predicate (isNameSurrogate, the walk's): a junction
// or a symbolic link is a link; a cloud-tag folder (OneDrive Files On-Demand,
// Known Folder Move) is a folder.
func childKind(attrs, tag uint32) ChildKind {
	switch {
	case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isNameSurrogate(tag):
		return ChildLink
	case attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return ChildFile
	}
	return ChildFolder
}

// MakeDir: ONE level, relative to this handle, FILE_CREATE with
// FILE_DIRECTORY_FILE and FILE_OPEN_REPARSE_POINT: any existing name (a link
// planted there included) is STATUS_OBJECT_NAME_COLLISION, ErrExists, and
// nothing is followed or made. Inherited ACLs (none set), no Mark of the Web
// on a folder (each file inside gets its own). The handle carries DELETE so
// Undo can remove OUR folder by it, and shares everything: it is closed at
// the end of the request (a rename into a folder held with more than
// GENERIC_READ was a sharing violation on a test VM; the files of a
// batch open the folder again by walking).
func (d *winDir) MakeDir(name string) (MadeDir, error) {
	h, err := ntOpen(d.h, name, windows.GENERIC_READ|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, createErr(err)
	}
	f, err := finalPath(h)
	if err != nil {
		if deleteByHandle(h) != nil { // ours and empty: we cannot judge where it is, so it goes
			err = ErrFolderLeft // and says so when it cannot: denied or not_found would say nothing was made
		}
		windows.CloseHandle(h)
		return nil, err
	}
	return &winMade{winDir{h: h, path: strings.TrimRight(f, `\`)}}, nil
}

type winMade struct{ winDir }

// Undo: the disposition by OUR handle; Windows refuses it for a folder that
// is not empty (STATUS_DIRECTORY_NOT_EMPTY), and it is never retried by path.
func (m *winMade) Undo() error { return deleteByHandle(m.h) }

// winPart: the part by its own handle, made in the directory handle dir.
type winPart struct {
	h   windows.Handle
	dir windows.Handle
}

func (w *winPart) WriteAt(b []byte, off int64) (int, error) {
	var n uint32
	ov := overlappedAt(off)
	err := windows.WriteFile(w.h, b, &n, ov)
	if errors.Is(err, windows.ERROR_DISK_FULL) {
		return int(n), ErrDiskFull
	}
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
	buf := aligned(max(renameInfoMin, off+2*len(u))) // it holds a handle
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
	if errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) ||
		errors.Is(err, windows.STATUS_INVALID_PARAMETER) { // what exFAT and FAT32 say of the newer class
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
	b := aligned(40)
	binary.LittleEndian.PutUint32(b[32:], windows.FILE_ATTRIBUTE_NORMAL)
	return werr(windows.SetFileInformationByHandle(w.h, windows.FileBasicInfo, &b[0], uint32(len(b))))
}

func (w *winPart) Delete() error { return deleteByHandle(w.h) }

// MarkDelete: from now on Windows itself removes the part when this handle closes, so also when this
// process ends in any way. While the mark is set nobody opens the part again, not even its own streams
// (the internet mark is written before and looked at after), and it cannot be renamed.
func (w *winPart) MarkDelete() error { return setDelete(w.h, 1) }

// ClearDelete takes the mark away: right before the rename.
func (w *winPart) ClearDelete() error { return setDelete(w.h, 0) }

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
