// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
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
	Remote() bool       // a network or mapped drive
	FileSystem() string // "NTFS", "ReFS", "FAT32", "exFAT" ...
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
	Close()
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
}

// Errors an FS reports, mapped to results.
var (
	ErrNotFound = errors.New("not found")
	ErrDenied   = errors.New("access denied")
	ErrExists   = errors.New("exists")
	ErrGone     = errors.New("the file was removed") // e.g. by the security software
	// ErrAnotherName: the name given is another file's 8.3 alias.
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
	case errors.Is(err, ErrAnotherName):
		return ExistsUnderAnotherName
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
	// the open download
	downDir  Dir
	downFile ReadFile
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
	r := &reader{b: p}
	switch typ {
	case HOpen:
		folder, name := str(r), str(r)
		size, off, rep := r.u64(), r.u64(), r.u8()
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil
		}
		return h.openUp(folder, name, size, off, rep == 1), nil
	case HWrite:
		off := r.u64()
		if r.bad || h.upFile == nil {
			return NotActive, nil
		}
		if _, err := h.upFile.WriteAt(r.b, int64(off)); err != nil {
			return mapErr(err), nil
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
	case HClean:
		folder, name := str(r), str(r)
		if r.bad || CheckName(name) != "" {
			return BadFrame, nil
		}
		if h.upFile != nil && strings.EqualFold(name, h.name) {
			return Busy, nil // never the part an open upload is writing
		}
		d, res := h.resolve(folder)
		if res != OK {
			return res, nil
		}
		defer d.Close()
		return mapErr(d.RemovePart(name + PartSuffix)), nil
	}
	return BadFrame, nil
}

// resolve opens a folder AS THE USER and checks where it really is:
// the path resolved from the handle, never the typed string. A network path
// is refused (the PC would authenticate to whatever host was typed), except a
// known folder the user's own Folder Redirection put on a share; the Startup
// folders are refused wherever a junction or an 8.3 name pointed from.
func (h *helperState) resolve(folder string) (Dir, Result) {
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
	d, err := h.fs.OpenDir(path)
	if err != nil {
		return nil, mapErr(err)
	}
	final, err := d.FinalPath()
	if err != nil {
		d.Close()
		return nil, HelperFailed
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
			d.Close()
			return nil, NetworkPath
		}
	}
	for _, s := range h.fs.Startup() {
		if under(final, s) {
			d.Close()
			return nil, StartupFolder
		}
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
	if h.upFile != nil {
		return Busy
	}
	if CheckName(name) != "" || CheckFolder(folder) != "" || off > size || size > MaxCap {
		return Fields
	}
	if CheckUploadName(name) != "" {
		return ExplorerFile
	}
	if CheckUploadFolder(folder) != "" {
		return UploadPlace
	}
	d, res := h.resolve(folder)
	if res != OK {
		return res
	}
	// An upload lands only inside Downloads, Desktop or Documents of
	// THIS user, judged on the RESOLVED path (a junction or an 8.3 name in
	// the typed words leads nowhere else), never in Documents' PowerShell
	// folders (profiles and modules run code)
	if fp, err := d.FinalPath(); err != nil || h.uploadPlace(fp) != OK {
		d.Close()
		if err != nil {
			return HelperFailed
		}
		return h.uploadPlace(fp)
	}
	// A volume that cannot hold the mark is refused, never
	// written unmarked (FAT32, exFAT: a USB stick).
	if fs := d.FileSystem(); fs != "NTFS" && fs != "ReFS" {
		d.Close()
		return NoMotW
	}
	free, total, err := d.Free()
	if err != nil {
		d.Close()
		return mapErr(err)
	}
	keep := total / 20
	if keep < 2<<30 {
		keep = 2 << 30
	}
	if need := size - off; free < need || free-need < keep {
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
	if fp, err := f.FinalPath(); err != nil || h.badFinal(fp, UnderKnown(folder)) || h.uploadPlace(parentOf(fp)) != OK {
		f.Delete()
		f.Close()
		d.Close()
		if err != nil {
			return HelperFailed
		}
		if h.badFinal(fp, UnderKnown(folder)) {
			return StartupFolder
		}
		return UploadPlace
	}
	// The mark BEFORE any data: there is never a moment where the
	// file exists unmarked; the stream survives the rename.
	if err := f.WriteStream("Zone.Identifier", []byte(MotW)); err != nil {
		f.Delete()
		f.Close()
		d.Close()
		return NoMotW
	}
	h.upDir, h.upFile, h.name, h.size = d, f, name, size
	return OK
}

// uploadPlace: OK when the resolved folder fp is one of this user's
// three known folders or below one, and not below Documents\WindowsPowerShell
// or Documents\PowerShell (compared on the resolved Documents, and on the
// resolved PowerShell folders where they exist: one may be a junction).
func parentOf(fp string) string {
	if i := strings.LastIndexByte(fp, '\\'); i > 0 {
		return fp[:i]
	}
	return fp
}

func (h *helperState) uploadPlace(fp string) Result {
	inside := false
	var docs string
	for _, w := range []string{KnownDownloads, KnownDesktop, KnownDocuments} {
		root := h.resolvedKnown(w)
		if root == "" {
			continue
		}
		if under(fp, root) {
			inside = true
		}
		if w == KnownDocuments {
			docs = root
		}
	}
	if !inside {
		return UploadPlace
	}
	if docs != "" {
		for _, ps := range []string{"WindowsPowerShell", "PowerShell"} {
			p := strings.TrimRight(docs, `\`) + `\` + ps
			if under(fp, p) {
				return UploadPlace
			}
			if d, err := h.fs.OpenDir(p); err == nil {
				f, err := d.FinalPath()
				d.Close()
				if err == nil && under(fp, f) {
					return UploadPlace
				}
			}
		}
	}
	return OK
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
func (h *helperState) finish(want []byte, replace bool) Result {
	d, f, name := h.upDir, h.upFile, h.name
	h.upFile, h.upDir = nil, nil
	defer d.Close()
	fail := func(r Result) Result {
		f.Delete()
		f.Close()
		return r
	}
	if !f.HasStream("Zone.Identifier") { // the mark must still be there (a resumed part too)
		return fail(NoMotW)
	}
	hs := sha256.New()
	buf := make([]byte, 256*1024)
	var off int64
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
// parses it; the page does, as untrusted text.
func (h *helperState) list(folder string) (Result, []byte) {
	d, res := h.resolve(folder)
	if res != OK {
		return res, nil
	}
	defer d.Close()
	es, more, err := d.List(MaxEntries)
	if err != nil {
		return mapErr(err), nil
	}
	b, _ := json.Marshal(struct {
		E    []Entry `json:"e"`
		More int     `json:"more,omitempty"`
	}{es, more})
	if len(b) > ListBudget {
		return ListCapped, nil
	}
	return OK, b
}
