// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// The files helper: `streamer.exe files`, started by the SERVICE with the
// console user's OWN token (WTSQueryUserToken, never the linked elevated
// token), in a kill-on-close job, its working directory the install
// folder, no socket, only its stdin and stdout (anonymous pipes with a
// SYSTEM-only security descriptor, handed over through the handle list).
// Every open, list, read, write, rename and delete is the USER's call, checked
// by NTFS against the user's token: a junction or a planted link leads only
// where that user could write anyway. SYSTEM never opens a path of the user's.
//
// The checks HERE protect the user from the technician and from a compromised
// ingest (a network path that would make the PC authenticate to a stranger,
// the Startup folder, a file without Mark of the Web, an overwrite nobody
// confirmed, a full disk). They cannot protect anything from the user: the
// helper is the user's process, and a user who removes a check gains only
// what the user could already do. The checks that protect the SYSTEM side and
// the server's record (signature, single use, cap, byte counts) are the
// service's and the worker's.

// MotW is the Zone.Identifier content, a constant (no field the
// network supplies goes into it).
const MotW = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://app.proxylink.dev/\r\n"

// FS is what the helper needs from the platform, as the user. The Windows
// implementation is fs_windows.go; tests use MemFS.
type FS interface {
	// Known resolves a known folder of THIS user (FOLDERID_Downloads ...).
	Known(word string) (string, error)
	// Startup: the resolved Startup folders (the user's and the common one).
	Startup() []string
	OpenDir(path string) (Dir, error)
}

// Dir is a directory opened by handle. After OpenDir, NOTHING
// is done by a path rebuilt from the folder's string: every open, the stream,
// the hash, the rename, the attributes and every delete go through this
// handle (names RELATIVE to it, one component, no backslash) or through the
// part's own handle. A folder swapped for a junction after it was opened
// (by another local user, in a folder that user can write) changes nothing
// for what this Dir does.
type Dir interface {
	// FinalPath: GetFinalPathNameByHandle's answer, normalised to "X:\..." for
	// a local volume and "\\host\share\..." for a network one.
	FinalPath() (string, error)
	Remote() bool // a network or mapped drive
	// Removable: Windows calls the drive a removable disk (a USB stick, a memory card). A
	// USB hard disk is a fixed one to Windows, and so is a cloud service's drive.
	Removable() bool
	// USB: Windows says that the disk under this folder's volume is connected by USB. False
	// when it does not say.
	USB() bool
	// FileSystem: "NTFS", "ReFS", "FAT", "FAT32", "exFAT" ...; "no-streams": a volume of any
	// other name that keeps no streams; "unknown": Windows does not say.
	FileSystem() string
	Free() (free, total uint64, err error)
	// Exists: an entry of that name, opened relative to the handle (an 8.3
	// name of another file answers yes; a link is not followed).
	Exists(name string) bool
	// RealName: the long name of the entry name resolves to, opened
	// relative to the handle (an 8.3 alias answers the other file's name).
	RealName(name string) (string, error)
	// FileID: the identity of the entry name resolves to (relative).
	FileID(name string) (uint64, error)
	// CreateNew: relative, create-new, the reparse point never followed,
	// hidden, no write or delete sharing: the part stays held until renamed.
	CreateNew(name string) (PartFile, error)
	// OpenPart opens an existing part for a resume, cut to size (relative,
	// never a reparse point).
	OpenPart(name string, size int64) (PartFile, error)
	// OpenRead (a download): relative; only a regular file; and the opened
	// file's final path must be this directory's final path + "\" + name
	// (a link in the folder never hands over another file).
	OpenRead(name string) (ReadFile, int64, error)
	// RemovePart deletes only a regular file that is no reparse point,
	// opened relative to the handle.
	RemovePart(name string) error
	List(max int) (entries []Entry, more int, err error)
	// ReadItem: what the entry's OWN handle says of it (never followed, opened for
	// its attributes only, which no other program's sharing refuses). The folder's
	// record of a file can be old.
	ReadItem(name string) (ItemInfo, error)
	// Synced: THIS folder's own handle carries a tag of the
	// cloud-files family (isCloudTag): the folder is inside a OneDrive (or
	// other sync engine's) root, pinned or not. A tag that cannot be read
	// answers true (a warning shown too often costs less than one missed).
	Synced() bool
	// SyncedUnknown: the last List could not see
	// cloud tags at all (Windows refused to expose placeholders to it), so an
	// entry of it without "y" is NOT known to be outside a sync engine.
	SyncedUnknown() bool
	// Unfilled: after List: Windows does not have this folder's own list on this PC, or
	// not all of it (a cloud folder that is still to be filled in), so what List gave says
	// nothing about what is in it. The entry of such a folder has the same mark (Cloud).
	// (In our tests an engine that was away made List FAIL; this is for the ones that say
	// nothing, or never say that their list is whole.)
	Unfilled() bool
	// Volume: the serial number of the volume the folder is on; 0: not known, or the
	// volume has none.
	Volume() uint32
	// OpenChild: the entry name, opened
	// RELATIVE to the handle and never followed (FILE_OPEN_REPARSE_POINT).
	// A name-surrogate reparse point (junction, symbolic link) is ChildLink
	// and is never opened as a folder; a reparse point that is no name
	// surrogate (OneDrive's cloud tags) is a plain folder; RealName is the
	// long name of what the name opened (an 8.3 alias answers the other
	// folder's). The Dir is set only for ChildFolder.
	OpenChild(name string) (Dir, Child, error)
	// MakeDir: ONE level, relative, FILE_CREATE with
	// the reparse point never followed: an existing name of any kind (a link
	// included) is ErrExists and nothing is created. Its handle can remove it
	// (Undo) only while it is empty.
	MakeDir(name string) (MadeDir, error)
	Close()
}

// ChildKind: what an entry opened by OpenChild is.
type ChildKind byte

const (
	ChildFolder ChildKind = iota + 1
	ChildFile
	ChildLink // a name surrogate (isNameSurrogate): a junction, a symbolic link
)

type Child struct {
	Kind     ChildKind
	RealName string // ChildFolder: the long name on disk
}

// MadeDir: a folder this helper just made, by the handle of OUR create.
type MadeDir interface {
	Dir
	// Undo deletes it BY THIS HANDLE (the disposition, never a path), which
	// the file system refuses for a folder that is no longer empty: never
	// retried by a path.
	Undo() error
}

// PartFile is an upload's part file, by its OWN handle from the create to the
// rename: the mark is written, the hash read and the rename made
// through it, so nothing can be swapped in between.
type PartFile interface {
	WriteAt(b []byte, off int64) (int, error)
	ReadAt(b []byte, off int64) (int, error)
	FinalPath() (string, error)
	// WriteStream / HasStream: the alternate data stream, opened RELATIVE to
	// this file's handle (stream: a constant of ours).
	WriteStream(stream string, data []byte) error
	HasStream(stream string) bool
	// Rename by this handle; the target is a name relative to the directory
	// handle the part was made in; an existing target is replaced only when
	// replace (the signed Replace).
	Rename(to string, replace bool) error
	ClearHidden() error // by handle
	Delete() error      // by handle
	// MarkDelete: the part goes when this handle closes, so also when this process ends in
	// any way; until ClearDelete nobody opens its streams or renames it. The support
	// program marks a part while it is written.
	MarkDelete() error
	ClearDelete() error
	ID() uint64
	Close() error
}

type ReadFile interface {
	ReadAt(b []byte, off int64) (int, error)
	Close() error
}

type Entry struct {
	Name     string    `json:"n"`
	Dir      bool      `json:"d,omitempty"`
	Size     int64     `json:"s"`
	Modified time.Time `json:"m"`
	// Link ("k"): a name-surrogate reparse point (a junction, a
	// symbolic link; the predicate of OpenChild and the walk), or a
	// reparse point whose tag the listing did not say (fail closed). A page
	// walk never descends into one.
	Link bool `json:"k,omitempty"`
	// Cloud ("c"): the data is not on the disk (RECALL_ON_OPEN,
	// RECALL_ON_DATA_ACCESS, OFFLINE): reading a file, or listing a folder,
	// makes the PC fetch it. Files and folders.
	Cloud bool `json:"c,omitempty"`
	// Synced ("y"): the entry's reparse tag is of the
	// cloud-files family (isCloudTag): a synced folder or file, pinned
	// (data on the disk, no "c") or not.
	Synced bool `json:"y,omitempty"`
	// What a rename or a delete is compared with, as
	// decimal strings since both pass 2^53: the last write, raw Windows time
	// ("" for a folder), and ItemFileID ("" for 0). The page sends them back
	// unchanged.
	Written string `json:"w,omitempty"`
	ID      string `json:"i,omitempty"`
}

// decimal: a number of the list, "" for 0.
func decimal(n uint64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

// Errors an FS reports, mapped to results.
var (
	ErrNotFound = errors.New("not found")
	// ErrNoMedium: the drive has nothing in it. To look or to download that is not_found. It is no proof
	// that an item is gone: see mustOpen.
	ErrNoMedium = fmt.Errorf("the drive is empty: %w", ErrNotFound)
	ErrDenied   = errors.New("access denied")
	ErrExists   = errors.New("exists")
	ErrGone     = errors.New("the file was removed") // e.g. by the security software
	ErrInUse    = errors.New("another program has it open")
	ErrNotEmpty = errors.New("the folder is not empty")
	ErrDiskFull = errors.New("the disk is full")
	// ErrAnotherName: the name given is another file's 8.3 alias.
	ErrFolderLeft  = errors.New("a folder was made and could not be removed")
	ErrAnotherName = errors.New("exists under another name")
)

func mapErr(err error) Result {
	switch {
	case err == nil:
		return OK
	case errors.Is(err, ErrNotFound):
		return NotFound
	case errors.Is(err, ErrDenied):
		return Denied
	case errors.Is(err, ErrExists):
		return Exists
	case errors.Is(err, ErrGone):
		return Removed
	case errors.Is(err, ErrInUse):
		return InUse
	case errors.Is(err, ErrNotEmpty):
		return FolderNotEmpty
	case errors.Is(err, ErrAnotherName):
		return ExistsUnderAnotherName
	case errors.Is(err, ErrFolderLeft):
		return FolderLeft
	case errors.Is(err, ErrRemote): // refused before anything opened it
		return NetworkPath
	}
	return HelperFailed
}

// ServeHelper is the helper process's loop: one request, one answer, until
// its stdin ends. It holds at most one open upload and one open download.
func ServeHelper(r io.Reader, w io.Writer, fs FS) error {
	h := &helperState{fs: fs}
	defer h.closeAll()
	for {
		typ, p, err := readPipe(r, MaxPipe)
		if err != nil {
			return err
		}
		if len(p) < 4 {
			return ErrPipe
		}
		res, body := h.do(typ, p[4:])
		out := append(append(append([]byte{}, p[:4]...), byte(res)), body...)
		if err := writePipe(w, TAnswer, out); err != nil {
			return err
		}
	}
}

type helperState struct {
	fs FS
	// the open upload
	upDir  Dir
	upFile PartFile
	name   string
	size   uint64
	// unmarked: it goes to a disk that cannot keep the internet mark (takesUnmarked)
	unmarked bool
	// sum: of what was written, in order from byte 0 up to summed; nil: finish reads the file (hashAsWritten)
	sum    hash.Hash
	summed uint64
	// the open download
	downDir  Dir
	downFile ReadFile
	asks     driveAsks
	people   lastProfiles // whose Startup and PowerShell folders are where (rules_wide.go)
	person   bool         // aPerson said yes: whom a process works as never changes
}

func (h *helperState) closeAll() {
	h.closeUp(false)
	h.closeDown()
}

func (h *helperState) closeUp(del bool) {
	if h.upFile != nil {
		if del {
			h.upFile.Delete() // by ITS handle, never a name looked up again
		}
		h.upFile.Close()
		h.upFile = nil
	}
	if h.upDir != nil {
		h.upDir.Close()
		h.upDir = nil
	}
}

func (h *helperState) closeDown() {
	if h.downFile != nil {
		h.downFile.Close()
		h.downFile = nil
	}
	if h.downDir != nil {
		h.downDir.Close()
		h.downDir = nil
	}
}

func str(r *reader) string { return string(r.bytes(int(r.u16()))) }

func (h *helperState) do(typ byte, p []byte) (Result, []byte) {
	if !h.person {
		if r := h.aPerson(); r != OK {
			return r, nil
		}
		h.person = true
	}
	r := &reader{b: p}
	switch typ {
	case HOpen:
		folder, name := str(r), str(r)
		size, off, rep := r.u64(), r.u64(), r.u8()
		base := str(r)
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil
		}
		return h.openUpIn(folder, name, size, off, rep == 1, base), nil
	case HWrite:
		off := r.u64()
		if r.bad || h.upFile == nil {
			return NotActive, nil
		}
		if h.sum != nil && off != h.summed {
			h.sum = nil // not in order: only the file itself can say then
		}
		if _, err := h.upFile.WriteAt(r.b, int64(off)); err != nil {
			if !supportRules { // that program's own ends delete it (ends_support.go)
				h.closeUp(true) // nobody asks for it again: no part stays, and the next copy may start
			}
			if errors.Is(err, ErrDiskFull) { // of a write only: an action has no such word
				return DiskFull, nil
			}
			return mapErr(err), nil
		}
		if h.sum != nil {
			h.sum.Write(r.b)
			h.summed += uint64(len(r.b))
		}
		return OK, nil
	case HFinish:
		sha := r.bytes(32)
		rep := r.u8()
		if r.bad || len(r.b) != 0 || h.upFile == nil {
			return NotActive, nil
		}
		return h.finish(sha, rep == 1), nil
	case HAbort:
		dir, mode := r.u8(), r.u8()
		if r.bad {
			return BadFrame, nil
		}
		if dir == Up {
			h.closeUp(mode == AbortDelete)
		} else {
			h.closeDown()
		}
		return OK, nil
	case HOpenDown:
		folder, name := str(r), str(r)
		size := r.u64()
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil
		}
		return h.openDown(folder, name, size), nil
	case HRead:
		off, n := r.u64(), r.bytes(4)
		if r.bad || h.downFile == nil {
			return NotActive, nil
		}
		b := make([]byte, binary.BigEndian.Uint32(n))
		k, err := h.downFile.ReadAt(b, int64(off))
		if err != nil && !(errors.Is(err, io.EOF) && k == len(b)) {
			if k < len(b) && errors.Is(err, io.EOF) {
				return SizeChanged, nil
			}
			return mapErr(err), nil
		}
		return OK, b
	case HList:
		folder := str(r)
		if r.bad {
			return BadFrame, nil
		}
		return h.list(folder)
	case HMkdir:
		folder, name, base := str(r), str(r), str(r)
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil
		}
		return h.mkdir(folder, name, base), nil
	case HClean:
		folder, name := str(r), str(r)
		if r.bad || CheckName(name) != "" {
			return BadFrame, nil
		}
		if h.upFile != nil && strings.EqualFold(name, h.name) {
			return Busy, nil // never the part an open upload is writing
		}
		d, res := h.resolveWith(folder, mustOpen(h.fs.OpenDir))
		if res != OK {
			return res, nil
		}
		defer d.Close()
		return mapErr(d.RemovePart(name + PartSuffix)), nil
	}
	return h.doMore(typ, r)
}

// resolve opens a folder AS THE USER and checks where it really is:
// the path resolved from the handle, never the typed string. A network path
// is refused (the PC would authenticate to whatever host was typed), except a
// known folder the user's own Folder Redirection put on a share; the Startup
// folders are refused wherever a junction or an 8.3 name pointed from.
func (h *helperState) resolve(folder string) (Dir, Result) {
	return h.resolveWith(folder, h.fs.OpenDir)
}

// resolveWith: resolve, the folder opened by open (act.go has its own).
func (h *helperState) resolveWith(folder string, open func(string) (Dir, error)) (Dir, Result) {
	if CheckFolder(folder) != "" {
		return nil, Fields
	}
	path, known := folder, UnderKnown(folder)
	if known {
		word, sub, _ := knownRoot(folder)
		p, err := h.fs.Known(word)
		if err != nil {
			return nil, mapErr(err)
		}
		path = p
		if sub != "" {
			path = strings.TrimRight(p, `\`) + `\` + sub
		}
	}
	d, err := open(path)
	if err != nil {
		return nil, mapErr(err)
	}
	if r := h.judge(d, folder); r != OK {
		d.Close()
		return nil, r
	}
	return d, OK
}

// mustOpen: open, for a change (a rename, a delete, a part that is removed). Its not_found is read as "it is
// gone", and what is on a drive that is not ready is not gone: helper_failed.
func mustOpen(open func(string) (Dir, error)) func(string) (Dir, error) {
	return func(p string) (Dir, error) {
		d, err := open(p)
		if errors.Is(err, ErrNoMedium) {
			return nil, errors.New("the drive is not ready")
		}
		return d, err
	}
}

// judge: where an opened folder really is, from its handle's final
// path: never a share but the user's own Folder Redirection of a known
// folder (and below it), never a Startup folder.
func (h *helperState) judge(d Dir, folder string) Result {
	known := UnderKnown(folder)
	final, err := d.FinalPath()
	if err != nil {
		return HelperFailed
	}
	// A network path is allowed only as the known folder the user's own
	// Folder Redirection put there, and what is below it. A folder below a
	// known folder that resolves to a share elsewhere (a junction in
	// Downloads to \\host\x) is refused like a typed one.
	if d.Remote() || strings.HasPrefix(final, `\\`) {
		root := ""
		if known {
			word, _, _ := knownRoot(folder)
			root = h.resolvedKnown(word)
		}
		if root == "" || !under(final, root) {
			return NetworkPath
		}
	}
	for _, s := range h.fs.Startup() {
		if under(final, s) {
			return StartupFolder
		}
	}
	return h.ours(final)
}

// resolveBelow: the folder of a batch. The BASE is
// resolved as any upload's folder (resolve: a local junction in the typed
// words is followed and judged on where it leads); every component of folder
// BELOW the base is opened relative to its parent, never followed: a name
// surrogate is folder_is_a_link, a file not_a_folder, and a folder whose real
// name is not the component (an 8.3 alias of another folder) is
// exists_under_another_name. The folder reached is judged again (judge,
// uploadPlace is the caller's). base "": resolve, as before folders.
func (h *helperState) resolveBelow(folder, base string) (Dir, Result) {
	if base == "" || base == folder {
		if base != "" && !baseOf(base, folder) {
			return nil, Fields
		}
		return h.resolve(folder)
	}
	if !baseOf(base, folder) {
		return nil, Fields
	}
	d, res := h.resolve(base)
	if res != OK {
		return nil, res
	}
	for _, c := range strings.Split(strings.TrimPrefix(folder[len(base):], `\`), `\`) {
		next, info, err := d.OpenChild(c)
		d.Close()
		if err != nil {
			return nil, mapErr(err)
		}
		switch {
		case info.Kind == ChildLink:
			return nil, FolderIsALink
		case info.Kind != ChildFolder || next == nil:
			if next != nil {
				next.Close()
			}
			return nil, NotAFolder
		case !sameName(info.RealName, c):
			next.Close()
			return nil, ExistsUnderAnotherName
		}
		d = next
	}
	if r := h.judge(d, folder); r != OK {
		d.Close()
		return nil, r
	}
	return d, OK
}

// under: p is s or inside it, compared without case (NTFS's default).
func under(p, s string) bool {
	if s == "" {
		return false
	}
	p, s = strings.ToLower(strings.TrimRight(p, `\`)), strings.ToLower(strings.TrimRight(s, `\`))
	return p == s || strings.HasPrefix(p, s+`\`)
}

func (h *helperState) openUp(folder, name string, size, off uint64, replace bool) Result {
	return h.openUpIn(folder, name, size, off, replace, "")
}

// openUpIn: an upload, in a batch below base when base is not "".
func (h *helperState) openUpIn(folder, name string, size, off uint64, replace bool, base string) Result {
	if h.upFile != nil {
		return Busy
	}
	if CheckName(name) != "" || CheckFolder(folder) != "" || off > size || size > MaxCap {
		return Fields
	}
	if supportRules && off != 0 {
		return Fields // no resume
	}
	if CheckUploadName(name) != "" {
		return ExplorerFile
	}
	if CheckUploadFolder(folder) != "" {
		return UploadPlace
	}
	d, res := h.resolveBelow(folder, base)
	if res != OK {
		return res
	}
	// Where an upload lands is judged on the RESOLVED path (a junction or
	// an 8.3 name in the typed words leads nowhere else): never in Documents'
	// PowerShell folders (profiles and modules run code)
	if fp, err := d.FinalPath(); err != nil || h.uploadPlace(fp) != OK {
		d.Close()
		if err != nil {
			return HelperFailed
		}
		return h.uploadPlace(fp)
	}
	old := ""
	if replace && d.Exists(name) {
		old = name // adding a file beside it is not the same as taking it away
	}
	if r := h.maySteer(d, folder, old, true); r != OK {
		d.Close()
		return r
	}
	// A volume that cannot hold the mark is refused, but for a managed
	// PC's stick, memory card or USB disk (takesUnmarked)
	unmarked, r := markOn(d)
	if r != OK {
		d.Close()
		return r
	}
	if fs := d.FileSystem(); (fs == "FAT" || fs == "FAT32") && size > fatFileMax {
		d.Close()
		return TooBig // now, and not after 4 GiB were copied
	}
	// Never a file Explorer cannot open or delete (the resolved path)
	if fp, _ := d.FinalPath(); tooLong(joinFinal(fp, name+PartSuffix), MaxFilePathUnits) {
		d.Close()
		return PathTooLong
	}
	free, total, err := d.Free()
	if err != nil {
		d.Close()
		return mapErr(err)
	}
	if need := size - off; free < need || free-need < spareRoom(d, total) {
		d.Close()
		return DiskFull
	}
	if d.Exists(name) && !replace {
		d.Close()
		return Exists
	}
	part := name + PartSuffix
	var f PartFile
	if off == 0 {
		if d.Exists(part) {
			d.Close()
			return PartExists // continue it (a resume) or let the cleaner have it
		}
		f, err = d.CreateNew(part)
	} else {
		f, err = d.OpenPart(part, int64(off))
	}
	if err != nil {
		d.Close()
		return mapErr(err)
	}
	// After the create, by the FILE's handle: still not in Startup, not on a
	// share (a junction swapped between the folder's open and the create
	// would show here).
	undo := func(r Result) Result {
		err := f.Delete()
		f.Close()
		d.Close()
		if supportRules && err != nil {
			return HelperFailed // it may still be there: the service looks (ends_support.go)
		}
		return r
	}
	if fp, err := f.FinalPath(); err != nil || h.badFinal(fp, UnderKnown(folder)) || h.uploadPlace(parentOf(fp)) != OK {
		if err != nil {
			return undo(HelperFailed)
		}
		if h.badFinal(fp, UnderKnown(folder)) {
			return undo(StartupFolder)
		}
		return undo(UploadPlace)
	}
	// The mark BEFORE any data: there is never a moment where the
	// file exists unmarked; the stream survives the rename.
	if !unmarked {
		if err := f.WriteStream("Zone.Identifier", []byte(MotW)); err != nil {
			return undo(NoMotW)
		}
	}
	if supportRules { // after the internet mark: a marked file's streams cannot be opened
		if err := f.MarkDelete(); err != nil {
			return undo(mapErr(err))
		}
	}
	h.upDir, h.upFile, h.name, h.size, h.unmarked = d, f, name, size, unmarked
	h.sum, h.summed = nil, 0
	if supportRules && size > hashAsWritten {
		h.sum = sha256.New()
	}
	return OK
}

// hashAsWritten: a file over this size is not read once more before it gets its name, in the support
// program. Reading 50 GiB takes up to 107 minutes (FinishRate), in the one loop that also answers a
// list and a download, and with no word to the server meanwhile. Its bytes are hashed as Windows
// takes them, in the process that writes them; the length is still asked of the file. What is
// given up: a disk that stored something else than it was given is not noticed for such a file.
const hashAsWritten = 1 << 30

// fatFileMax: the largest file FAT and FAT32 can hold. exFAT has no such end.
const fatFileMax = 1<<32 - 1

// markOn: whether a file made in d can say that it came from the internet. By the file
// system's NAME: only the three that are known to keep no streams may go without
// (takesUnmarked); on NTFS and ReFS a mark that cannot be written is a refusal.
func markOn(d Dir) (unmarked bool, r Result) {
	switch d.FileSystem() {
	case "NTFS", "ReFS":
		return false, OK
	case "FAT", "FAT32", "exFAT":
		if takesUnmarked(d) {
			return true, OK
		}
	}
	return false, NoMotW
}

// spare: what a copy leaves free on a disk that Windows itself may need.
func spare(total uint64) uint64 { return max(total/20, 2<<30) }

// joinFinal: a name in the folder whose final path is fp.
func joinFinal(fp, name string) string { return strings.TrimRight(fp, `\`) + `\` + name }

// tooLong: p is longer than max UTF-16 units.
func tooLong(p string, max int) bool { return len(utf16.Encode([]rune(p))) > max }

// lastPart: the last component of a final path.
func lastPart(fp string) string {
	fp = strings.TrimRight(fp, `\`)
	return fp[strings.LastIndexByte(fp, '\\')+1:]
}

// mkdir (HMkdir, a Dir 3 transfer):
// make ONE folder, name, in folder (below base when base is not ""), as the
// user. Never more than one level and never implicitly: a missing parent is
// not_found (resolve creates nothing). On a collision the name is opened,
// never followed, and judged: a plain folder (a cloud-tag folder too)
// whose real name is the one asked is exists, used and merged into; a link is
// folder_is_a_link; a file not_a_folder; another folder's 8.3 alias
// exists_under_another_name. A folder we made that lands anywhere it may not
// is removed by OUR handle, only while empty; one that cannot be is
// folder_made_not_removed.
func (h *helperState) mkdir(folder, name, base string) Result {
	if h.upFile != nil {
		return Busy // one up at a time: the service serializes Dir 3 with uploads
	}
	if CheckName(name) != "" || CheckFolder(folder) != "" {
		return Fields
	}
	if CheckFolderName(name) != "" {
		return ExplorerFile
	}
	if CheckUploadFolder(folder) != "" || CheckUploadFolder(below(folder, name)) != "" {
		return UploadPlace
	}
	d, res := h.resolveBelow(folder, base)
	if res != OK {
		return res
	}
	defer d.Close()
	fp, err := d.FinalPath()
	if err != nil {
		return HelperFailed
	}
	if r := h.uploadPlace(fp); r != OK {
		return r
	}
	if r := h.maySteer(d, folder, "", true); r != OK {
		return r
	}
	if _, r := markOn(d); r != OK {
		return r // the files inside could not carry the mark (target-wide)
	}
	want := joinFinal(fp, name)
	if tooLong(want, MaxFolderPathUnits) {
		return PathTooLong
	}
	// The would-be folder judged BEFORE it exists (a PowerShell folder
	// where the resolved parent is Documents, AppData through a redirected
	// Documents ...)
	if r := h.uploadPlace(want); r != OK {
		return r
	}
	m, err := d.MakeDir(name)
	if errors.Is(err, ErrExists) {
		return h.existing(d, folder, name)
	}
	if err != nil {
		return mapErr(err)
	}
	defer m.Close()
	// after the create, by OUR folder's handle (a junction swapped between
	// the parent's open and the create would show here)
	mp, err := m.FinalPath()
	bad := HelperFailed
	if err == nil {
		bad = OK
		switch {
		case h.judge(m, below(folder, name)) != OK:
			bad = h.judge(m, below(folder, name))
		case h.uploadPlace(mp) != OK:
			bad = h.uploadPlace(mp)
		case tooLong(mp, MaxFolderPathUnits):
			bad = PathTooLong
		case !sameName(lastPart(mp), name):
			bad = ExistsUnderAnotherName
		}
	}
	if bad != OK {
		if m.Undo() != nil {
			return FolderLeft
		}
		return bad
	}
	return OK
}

// existing: the name is taken in d (the folder named folder). Opened, never
// followed, and judged like the folder we make.
func (h *helperState) existing(d Dir, folder, name string) Result {
	c, info, err := d.OpenChild(name)
	if err != nil {
		return mapErr(err)
	}
	switch info.Kind {
	case ChildLink:
		return FolderIsALink
	case ChildFolder:
	default:
		if c != nil {
			c.Close()
		}
		return NotAFolder
	}
	defer c.Close()
	if !sameName(info.RealName, name) {
		return ExistsUnderAnotherName
	}
	if r := h.judge(c, below(folder, name)); r != OK {
		return r
	}
	cp, err := c.FinalPath()
	if err != nil {
		return HelperFailed
	}
	if r := h.uploadPlace(cp); r != OK {
		return r
	}
	if tooLong(cp, MaxFolderPathUnits) {
		return PathTooLong
	}
	return Exists // a plain folder of that name: used, merged into
}

func parentOf(fp string) string {
	if i := strings.LastIndexByte(fp, '\\'); i > 0 {
		return fp[:i]
	}
	return fp
}

// uploadPlace: OK when something may be changed in the resolved folder fp: never in
// a Recycle Bin's own folder (inBin), never below Documents\WindowsPowerShell or Documents\PowerShell (compared on the resolved
// Documents, and on the resolved PowerShell folders where they exist: one may be a
// junction). In the support program only inside this user's three known folders, and never
// in AppData (elsewhere).
func (h *helperState) uploadPlace(fp string) Result {
	if h.inBin(fp) {
		return UploadPlace
	}
	inside := false
	docs := ""
	for _, w := range []string{KnownDownloads, KnownDesktop, KnownDocuments} {
		root := h.resolvedKnown(w)
		if root != "" && under(fp, root) {
			inside = true
		}
		if w == KnownDocuments {
			docs = root
		}
	}
	if r := h.elsewhere(fp, inside); r != OK {
		return r
	}
	if docs == "" { // it cannot be opened now: by its name then
		docs, _ = h.fs.Known(KnownDocuments)
	}
	if docs != "" {
		for _, p := range h.powerShell(docs) {
			if under(fp, p) {
				return UploadPlace
			}
		}
	}
	return OK
}

// inBin: the resolved path p is a Recycle Bin's own folder, or in it. What lies there is an
// item and its note, made by Windows: a changed one restores wrongly or not at all, and
// "in this user's bin" would prove nothing of a delete (act.go, rule 14). The bin is in the
// root of a volume, so also where one is mounted in a folder, and in the root of a
// redirected folder: on a share every folder of that name counts. A copy of an old disk may
// hold one like any other folder.
func (h *helperState) inBin(p string) bool {
	parts := strings.Split(p, `\`)
	for i, c := range parts {
		if i > 0 && strings.EqualFold(c, binFolder) && (strings.HasPrefix(p, `\\`) || h.volumeRoot(strings.Join(parts[:i], `\`))) {
			return true
		}
	}
	return false
}

// volumeRoot: the local folder p ("C:" is the root of C) is where a volume begins, or nobody
// can tell.
func (h *helperState) volumeRoot(p string) bool {
	if len(p) == 2 {
		return true
	}
	volume := func(p string) (uint32, bool) {
		if len(p) == 2 {
			p += `\`
		}
		d, err := h.fs.OpenDir(p)
		if err != nil {
			return 0, false
		}
		defer d.Close()
		return d.Volume(), true
	}
	v, ok := volume(p)
	up, okUp := volume(parentOf(p))
	return !ok || !okUp || v != up
}

// powerShell: PowerShell's own folders below the resolved Documents, as named
// and, where they exist, as they resolve.
func (h *helperState) powerShell(docs string) (out []string) {
	for _, ps := range []string{"WindowsPowerShell", "PowerShell"} {
		p := strings.TrimRight(docs, `\`) + `\` + ps
		out = append(out, p)
		if d, err := h.fs.OpenDir(p); err == nil {
			f, err := d.FinalPath()
			d.Close()
			if err == nil {
				out = append(out, f)
			}
		}
	}
	return out
}

// appData: the resolved AppData folders of this user (Roaming, Local,
// LocalLow, and the profile's AppData itself), lexically and as opened.
func (h *helperState) appData() []string {
	var out []string
	add := func(p string) {
		if p != "" {
			out = append(out, p)
		}
	}
	for _, w := range []string{knownRoamingData, knownLocalData, knownLocalLowData} {
		if p, err := h.fs.Known(w); err == nil {
			add(p)
		}
		add(h.resolvedKnown(w))
	}
	if home, err := h.fs.Known(knownProfile); err == nil && home != "" {
		add(strings.TrimRight(home, `\`) + `\AppData`)
		if r := h.resolvedKnown(knownProfile); r != "" {
			add(strings.TrimRight(r, `\`) + `\AppData`)
		}
	}
	return out
}

// resolvedKnown: the final path of a known folder of this user, "" when it
// cannot be opened.
func (h *helperState) resolvedKnown(word string) string {
	p, err := h.fs.Known(word)
	if err != nil {
		return ""
	}
	d, err := h.fs.OpenDir(p)
	if err != nil {
		return ""
	}
	defer d.Close()
	f, err := d.FinalPath()
	if err != nil {
		return ""
	}
	return f
}

func (h *helperState) badFinal(fp string, known bool) bool {
	parent := fp
	if i := strings.LastIndexByte(fp, '\\'); i > 0 {
		parent = fp[:i]
	}
	if !known && strings.HasPrefix(fp, `\\`) {
		return true
	}
	for _, s := range h.fs.Startup() {
		if under(parent, s) {
			return true
		}
	}
	return false
}

// finish: through the part's OWN handle, still open with no write or
// delete sharing: the mark must still be there, the bytes on disk hash to
// the signed hash, then the rename by that handle into the directory handle
// (an existing file replaced only with the signed Replace, and only a
// file whose REAL name is the signed one), the hidden attribute cleared by
// handle. After the handle is closed, the file is looked up again (relative
// to the directory): gone or another file = removed, probably by the
// security software when the file was closed.
//
// In the support program the part carries its delete mark until everything but the
// rename is done, and the internet mark can only be looked at after that. Nothing may
// set the delete mark once the file has its name.
func (h *helperState) finish(want []byte, replace bool) Result {
	d, f, name := h.upDir, h.upFile, h.name
	h.upFile, h.upDir = nil, nil
	defer d.Close()
	fail := func(r Result) Result {
		f.Delete()
		f.Close()
		return r
	}
	if !supportRules && !h.unmarked && !f.HasStream("Zone.Identifier") { // the mark must still be there (a resumed part too)
		return fail(NoMotW)
	}
	hs := sha256.New()
	buf := make([]byte, 256*1024)
	var off int64
	if h.sum != nil && h.summed == h.size {
		hs, off = h.sum, int64(h.size)
		if n, _ := f.ReadAt(buf[:1], off-1); n != 1 { // the last byte is there
			return fail(Differs)
		}
	}
	for off < int64(h.size) {
		n, err := f.ReadAt(buf, off)
		hs.Write(buf[:n])
		off += int64(n)
		if err != nil {
			break
		}
	}
	if uint64(off) != h.size || string(hs.Sum(nil)) != string(want) {
		return fail(Differs)
	}
	// the part must not be longer either
	if n, _ := f.ReadAt(buf[:1], off); n != 0 {
		return fail(Differs)
	}
	if replace && d.Exists(name) {
		// Replace only the file the technician saw by its long name,
		// never another file whose 8.3 alias is the name signed
		real, err := d.RealName(name)
		if err != nil {
			return fail(mapErr(err))
		}
		if !strings.EqualFold(real, name) {
			return fail(ExistsUnderAnotherName)
		}
	}
	if supportRules {
		if err := f.ClearDelete(); err != nil {
			return fail(mapErr(err))
		}
		if !h.unmarked && !f.HasStream("Zone.Identifier") {
			return fail(NoMotW)
		}
	}
	if err := f.Rename(name, replace); err != nil {
		return fail(mapErr(err))
	}
	f.ClearHidden()
	id := f.ID()
	f.Close()
	if got, err := d.FileID(name); err != nil || got != id {
		return Removed
	}
	return OK
}

func (h *helperState) openDown(folder, name string, size uint64) Result {
	if h.downFile != nil {
		return Busy
	}
	if CheckName(name) != "" {
		return Fields
	}
	d, res := h.resolve(folder)
	if res != OK {
		return res
	}
	f, got, err := d.OpenRead(name) // relative, regular, its final path this folder + name
	if err != nil {
		d.Close()
		return mapErr(err)
	}
	if uint64(got) != size {
		f.Close()
		d.Close()
		return SizeChanged
	}
	h.downDir, h.downFile = d, f
	return OK
}

// list: names, kind, size, time; at most MaxEntries, the rest a count. The
// output is the helper's own bytes: nobody on the SYSTEM side or on ingest
// parses it; the page does, as untrusted text. Before it stands the volume's
// serial number (listHead), for the service.
func (h *helperState) list(folder string) (Result, []byte) {
	if folder == KnownDrives {
		r, b := h.listDrives()
		if r != OK {
			return r, nil
		}
		return OK, append(make([]byte, listHead), b...)
	}
	folder, from := listFrom(folder)
	d, res := h.resolve(folder)
	if res != OK {
		return res, nil
	}
	defer d.Close()
	es, more, err := d.List(from + MaxEntries)
	if err != nil {
		return mapErr(err), nil
	}
	es = es[min(from, len(es)):]
	ReadAgain(d, es, listReadMost)
	if es == nil {
		es = []Entry{} // an empty folder is "e":[], never "e":null (the page reads null as a listing that failed)
	}
	// "y" on the answer: the LISTED folder itself is synced
	// by a cloud engine (its own handle's tag), so an upload into it is
	// uploaded on by OneDrive. omitempty: a listing elsewhere is byte for
	// byte what it was. "yu": the entries' "y" could not be read
	// in this listing, so its absence on an entry says nothing (the folder's
	// own "y" is then true: unknown answers true). omitempty too.
	// "c" on the answer: the folder's own list is not here (Unfilled), as "c" on an
	// entry. With no entries it means "not known", never "empty". omitempty too.
	es, more = fitList(es, more)
	b, _ := json.Marshal(struct {
		E       []Entry `json:"e"`
		More    int     `json:"more,omitempty"`
		Cloud   bool    `json:"c,omitempty"`
		Synced  bool    `json:"y,omitempty"`
		Unknown bool    `json:"yu,omitempty"`
	}{es, more, d.Unfilled(), d.Synced(), d.SyncedUnknown()})
	if len(b) > ListBudget {
		return ListCapped, nil
	}
	return OK, append(binary.BigEndian.AppendUint32(nil, d.Volume()), b...)
}

// listReadMost: how long a list reads files by their handles, all of them
// together. What is not reached keeps the folder's record.
const listReadMost = time.Second

// ReadAgain puts into es the size and the time each file's own handle says: NTFS updates the folder's record late, for a file
// that is open or was written through another hard link, and what a page sends
// back is compared with the handle. Only where the handle is still the listed item
// (its id); a cloud file whose data is not on the disk is left alone. It stops
// after most and says how many it read, and whether that was all of them: false when one
// file's size is still only the folder's word. Exported for tests, which measure it.
func ReadAgain(d Dir, es []Entry, most time.Duration) (read int, all bool) {
	fs := d.FileSystem()
	began := time.Now()
	all = true
	for i := range es {
		e := &es[i]
		if e.Dir || e.Link || e.Cloud {
			continue
		}
		if e.ID == "" {
			all = false
			continue
		}
		if time.Since(began) >= most {
			return read, false
		}
		read++
		n, err := d.ReadItem(e.Name)
		if err != nil || n.Folder || n.Link || decimal(ItemFileID(fs, n.High, n.Low)) != e.ID {
			all = false
			continue
		}
		e.Size, e.Written, e.Modified = int64(n.Size), decimal(n.Written), fromWinTime(n.Written)
	}
	return read, all
}

// fromWinTime: Windows' time (100 ns since 1601) as the list shows it.
func fromWinTime(t uint64) time.Time {
	return time.Unix(0, (int64(t)-116444736000000000)*100)
}

// fitList cuts a list where its JSON would pass ListBudget, and counts the rest
// in more: a full folder with long names still lists.
func fitList(es []Entry, more int) ([]Entry, int) {
	left := ListBudget - 128 // what stands around the entries
	for i, e := range es {
		b, _ := json.Marshal(e)
		if left -= len(b) + 1; left < 0 {
			return es[:i], more + len(es) - i
		}
	}
	return es, more
}
