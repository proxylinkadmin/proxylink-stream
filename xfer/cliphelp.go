// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
)

// The helper's half of a paste: it makes the folder, takes the uploads into it, and puts what
// came on the clipboard, all as the signed-in user.
//
//	%LOCALAPPDATA%\ProxyLink\Clipboard\<16 hex of the session>\<paste>\
//
// Every level is opened relative to the one above and never followed. A part goes by itself when this process ends
// before it is whole; a picture and a text never get a name at all: they go when they are on the clipboard.

// Clip is the user's clipboard (package inject). mark: what tells later whether it still holds this.
type Clip interface {
	Files(paths []string, mark [16]byte) error
	Picture(png []byte, mark [16]byte) error
	Text(utf8 []byte, mark [16]byte) error
	Ours(mark [16]byte) bool
	Empty(mark [16]byte) error // only while it is Ours
	// EmptyLost: whatever is there with a mark of ours that is not one of live. Without such a mark it is the user's.
	EmptyLost(live [][16]byte) error
}

type pasteItem struct {
	name string
	size uint64
}

type pasteState struct {
	what byte // of the open upload; 0: no paste
	sess [16]byte
	n    uint32
	// the whole picture or text, held open until it is on the clipboard
	held     PartFile
	heldSess [16]byte
	heldN    uint32
	heldWhat byte
	heldSize uint64
	items    []pasteItem
}

func (h *helperState) letGo() {
	if h.paste.held != nil {
		h.paste.held.Close() // it carries the delete mark
		h.paste.held = nil
	}
}

func (h *helperState) hold(f PartFile) {
	h.letGo()
	p := &h.paste
	p.held, p.heldSess, p.heldN, p.heldWhat, p.heldSize = f, p.sess, p.n, p.what, h.size
}

func session16(r *reader) (s [16]byte) {
	copy(s[:], r.bytes(16))
	return s
}

// sixteens: count(2) and as many pieces of 16 bytes.
func sixteens(r *reader) (all [][16]byte) {
	for n := int(r.u16()); n > 0 && !r.bad; n-- {
		all = append(all, session16(r))
	}
	return all
}

func (h *helperState) doClip(typ byte, r *reader) (Result, []byte, bool) {
	if supportRules {
		return 0, nil, false
	}
	if typ == HClipSweep { // also without a clipboard (the view-only build): another build may have left it
		keep, sessions, marks := r.u32(), sixteens(r), sixteens(r)
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil, true
		}
		return h.sweepLost(time.Duration(keep)*time.Millisecond, sessions, marks), nil, true
	}
	if h.clip == nil {
		return 0, nil, false
	}
	switch typ {
	case HClipOpen:
		sess, n, what, name, size := session16(r), r.u32(), r.u8(), str(r), r.u64()
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil, true
		}
		return h.openPaste(sess, n, what, name, size), nil, true
	case HClipNames:
		first, count := r.u32(), int(r.u16())
		if first == 0 {
			h.paste.items = nil
		}
		if r.bad || int(first) != len(h.paste.items) {
			return BadFrame, nil, true
		}
		for ; count > 0 && !r.bad; count-- {
			h.paste.items = append(h.paste.items, pasteItem{str(r), r.u64()})
		}
		if r.bad || len(r.b) != 0 {
			h.paste.items = nil
			return BadFrame, nil, true
		}
		return OK, nil, true
	case HClipPut:
		sess, n, what, count, mark := session16(r), r.u32(), r.u8(), r.u32(), session16(r)
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil, true
		}
		return h.putPaste(sess, n, what, int(count), mark), nil, true
	case HClipEmpty:
		mark := session16(r)
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil, true
		}
		return clipErr(h.clip.Empty(mark)), nil, true
	case HClipClean:
		sess, n := session16(r), r.u32()
		if r.bad || len(r.b) != 0 {
			return BadFrame, nil, true
		}
		return h.cleanPaste(sess, n), nil, true
	}
	return 0, nil, false
}

// clipWord: the word of a paste, as it was signed.
func clipWord(what byte, n uint32) string {
	return KnownClipboard + `\` + strconv.FormatUint(uint64(n), 10) + map[byte]string{ClipPicture: `\picture`, ClipText: `\text`}[what]
}

func sessionName(sess [16]byte) string { return hex.EncodeToString(sess[:8]) }

func isSessionName(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 8 && s == hex.EncodeToString(b)
}

var clipRoot = []string{"ProxyLink", "Clipboard"}

// pasteDir opens the folder below LocalAppData that names say; make: what is missing is made. A clean up may take an empty
// level away between its look and ours, so making it is tried again.
func (h *helperState) pasteDir(make bool, names ...string) (d Dir, r Result) {
	for i := 0; i < 5; i++ {
		if d, r = h.pasteDirOnce(make, names...); !make || r != NotFound && r != Denied {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return d, r
}

func (h *helperState) pasteDirOnce(make bool, names ...string) (Dir, Result) {
	root, err := h.fs.Known(knownLocalData)
	if err != nil {
		return nil, mapErr(err)
	}
	d, err := h.fs.OpenDir(root)
	if err != nil {
		return nil, mapErr(err)
	}
	if d.Remote() {
		d.Close()
		return nil, NetworkPath
	}
	for _, c := range append(append([]string{}, clipRoot...), names...) {
		next, info, err := d.OpenChild(c)
		if make && errors.Is(err, ErrNotFound) {
			var m MadeDir
			if m, err = d.MakeDir(c); err == nil {
				m.Close() // opened again below: a handle that may delete refuses a rename into it
			}
			if err == nil || errors.Is(err, ErrExists) {
				next, info, err = d.OpenChild(c)
			}
		}
		d.Close()
		switch {
		case err != nil:
			return nil, mapErr(err)
		case info.Kind == ChildLink:
			return nil, FolderIsALink
		case info.Kind != ChildFolder || next == nil:
			return nil, NotAFolder
		case !sameName(info.RealName, c):
			next.Close()
			return nil, ExistsUnderAnotherName
		}
		d = next
	}
	return d, OK
}

// pastePlace: the resolved folder is below ours, wherever Windows keeps this user's LocalAppData.
func (h *helperState) pastePlace(fp string) Result {
	root := h.resolvedKnown(knownLocalData)
	for _, c := range clipRoot {
		if root != "" {
			root = joinFinal(root, c)
		}
	}
	if !under(fp, root) {
		return UploadPlace
	}
	return OK
}

func (h *helperState) openPaste(sess [16]byte, n uint32, what byte, name string, size uint64) Result {
	if h.upFile != nil {
		return Busy
	}
	word := clipWord(what, n)
	if w, m, ok := ClipFolder(word); !ok || w != what || m != n || CheckClipUpload(word, name, size) != "" || size > MaxCap {
		return Fields
	}
	if what != ClipFiles {
		h.letGo() // a newer picture or text: the older one was not taken
	}
	d, res := h.pasteDir(true, sessionName(sess), strconv.FormatUint(uint64(n), 10))
	if res != OK {
		return res
	}
	h.paste.sess, h.paste.n = sess, n
	return h.openIn(d, name, size, 0, false, false, h.pastePlace, what)
}

// putPaste: what of paste n was uploaded whole goes on the clipboard. If the clipboard still holds it, nothing is done
// but to see that the files are there. not_found: it is not here any more, and has to be sent again.
func (h *helperState) putPaste(sess [16]byte, n uint32, what byte, count int, mark [16]byte) Result {
	if what != ClipFiles {
		p := &h.paste
		if h.clip.Ours(mark) {
			return OK
		}
		if p.held == nil || p.heldSess != sess || p.heldN != n || p.heldWhat != what || count != 1 {
			return NotFound
		}
		b := make([]byte, p.heldSize)
		if k, err := p.held.ReadAt(b, 0); k != len(b) {
			h.letGo()
			if err == nil || errors.Is(err, io.EOF) {
				return NotFound
			}
			return mapErr(err)
		}
		put := h.clip.Picture
		if what == ClipText {
			put = h.clip.Text
		}
		r := clipErr(put(b, mark))
		if r == OK || r == Fields || r == TooBig { // done, or it never will be
			h.letGo()
		}
		return r
	}
	items := h.paste.items
	if count == 0 || count != len(items) {
		return NotFound
	}
	d, res := h.pasteDir(false, sessionName(sess), strconv.FormatUint(uint64(n), 10))
	if res != OK {
		return res
	}
	defer d.Close()
	fp, err := d.FinalPath()
	if err != nil {
		return HelperFailed
	}
	paths := make([]string, len(items))
	for i, it := range items {
		info, err := d.ReadItem(it.name)
		if err != nil {
			return mapErr(err)
		}
		if info.Folder || info.Link || info.Size != it.size {
			return NotFound
		}
		paths[i] = joinFinal(fp, it.name)
	}
	if h.clip.Ours(mark) {
		return OK
	}
	return clipErr(h.clip.Files(paths, mark))
}

func clipErr(err error) Result {
	switch {
	case err == nil:
		return OK
	case errors.Is(err, clipdata.ErrTooLarge):
		return TooBig
	case errors.Is(err, clipdata.ErrNotPNG), errors.Is(err, clipdata.ErrText), errors.Is(err, clipdata.ErrPaths):
		return Fields
	case errors.Is(err, clipdata.ErrDesktop):
		return Locked
	}
	return InUse // another program holds the clipboard, or Windows has no memory for it: a second try may do
}

// cleanPaste deletes the folder of paste n of a session, or (n = 0) of the whole session.
func (h *helperState) cleanPaste(sess [16]byte, n uint32) Result {
	if h.paste.held != nil && h.paste.heldSess == sess && (n == 0 || h.paste.heldN == n) {
		h.letGo()
	}
	root, res := h.pasteDir(false)
	if res != OK {
		return res
	}
	one := ""
	if n != 0 {
		one = strconv.FormatUint(uint64(n), 10)
	}
	res = mapErr(eraseSession(root, sessionName(sess), one))
	root.Close()
	if n == 0 && res == OK {
		h.dropEmpty()
	}
	return res
}

// eraseSession: the folders of a session's pastes and what lies directly in them, never deeper: we made nothing deeper.
// one: only that paste.
func eraseSession(root Dir, session, one string) error {
	s, info, err := root.OpenChild(session)
	if err != nil {
		return err
	}
	if info.Kind != ChildFolder || s == nil {
		return ErrDenied
	}
	pastes := []Entry{{Name: one, Dir: true}}
	if one == "" {
		if pastes, _, err = s.List(MaxEntries); err != nil {
			s.Close()
			return err
		}
	}
	failed := func(e error) { // the first reason; a program that has a file open is the one worth waiting for
		if err == nil || errors.Is(e, ErrInUse) {
			err = e
		}
	}
	for _, p := range pastes {
		if d, info, e := s.OpenChild(p.Name); e == nil && info.Kind == ChildFolder && d != nil {
			for {
				es, more, e := d.List(MaxEntries)
				gone := 0
				for _, f := range es {
					if e := d.Erase(f.Name); e == nil {
						gone++
					} else {
						failed(e)
					}
				}
				if e != nil || more == 0 || gone == 0 {
					break
				}
			}
			d.Close()
		}
		if e := s.Erase(p.Name); e != nil && !errors.Is(e, ErrNotFound) {
			failed(e)
		}
	}
	s.Close()
	if one == "" && err == nil {
		err = root.Erase(session)
	}
	return err
}

// dropEmpty: our two levels go too when nothing is in them. One that holds something, ours or not, is refused by the file
// system.
func (h *helperState) dropEmpty() {
	for n := len(clipRoot); n > 0; n-- {
		root, err := h.fs.Known(knownLocalData)
		if err != nil {
			return
		}
		d, err := h.fs.OpenDir(root)
		if err != nil {
			return
		}
		for _, c := range clipRoot[:n-1] {
			next, info, err := d.OpenChild(c)
			d.Close()
			if err != nil {
				return
			}
			if info.Kind != ChildFolder || next == nil {
				return
			}
			d = next
		}
		err = d.Erase(clipRoot[n-1])
		d.Close()
		if err != nil && !errors.Is(err, ErrNotFound) {
			return
		}
	}
}

// sweepLost: what is nobody's (clipsweep.go). The clipboard at once; the folder of a session that is not in live once nothing
// in it changed for keep. OK: nothing of ours is left but what is live; busy: something is, look again; in_use: the clipboard
// could not be looked at.
func (h *helperState) sweepLost(keep time.Duration, live, marks [][16]byte) Result {
	clip := OK
	if h.clip != nil {
		clip = clipErr(h.clip.EmptyLost(marks))
	}
	left, res := h.sweepFolders(keep, live)
	switch {
	case clip != OK:
		return clip
	case res != OK && res != NotFound:
		return res
	case left:
		return Busy
	}
	return OK
}

func (h *helperState) sweepFolders(keep time.Duration, live [][16]byte) (left bool, r Result) {
	root, res := h.pasteDir(false)
	if res != OK {
		return false, res // not_found: there is none
	}
	mine := map[string]bool{}
	for _, s := range live {
		mine[sessionName(s)] = true
	}
	for {
		es, more, err := root.List(MaxEntries)
		if err != nil {
			root.Close()
			return true, mapErr(err)
		}
		gone := 0
		left = false
		for _, e := range es {
			if !e.Dir || e.Link || !isSessionName(e.Name) || mine[e.Name] {
				continue // not ours, or somebody's
			}
			if keep > 0 && young(root, e, keep) || eraseSession(root, e.Name, "") != nil {
				left = true
				continue
			}
			gone++
		}
		if more == 0 || gone == 0 {
			break
		}
	}
	root.Close()
	if !left {
		h.dropEmpty()
	}
	return left, OK
}

// young: something in the session's folder e was made less than keep ago. A time that is still to come is no reason to wait.
func young(root Dir, e Entry, keep time.Duration) bool {
	is := func(t time.Time) bool { a := time.Since(t); return a >= 0 && a < keep }
	if is(e.Modified) {
		return true
	}
	s, info, err := root.OpenChild(e.Name)
	if err != nil || info.Kind != ChildFolder || s == nil {
		return false
	}
	defer s.Close()
	es, _, _ := s.List(MaxEntries)
	for _, p := range es {
		if is(p.Modified) {
			return true
		}
	}
	return false
}

func appendItem(b []byte, it pasteItem) []byte {
	return binary.BigEndian.AppendUint64(appendStr(b, it.name), it.size)
}
