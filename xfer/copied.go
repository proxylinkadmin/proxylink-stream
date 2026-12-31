// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// What is copied ON this PC and is more than a short text: files, a picture, a long text. A managed PC's
// only: the support program holds none of this file.
//
//	known:copied\<number of the C or X key>     a LIST: what did that key copy? 0: the button, whatever is there
//	known:copied\<n>\picture                    a DOWNLOAD of copy n's picture, named picture.png
//	known:copied\<n>\text                       a DOWNLOAD of its text, named text.txt, UTF-8
//
// The list's answer is sealed with the session's input key (CopiedTag), so nobody between can make or change one. Copied files
// are then ordinary downloads by their real path. ⛔ The word is no folder for anything else: CheckFolder refuses it, so an
// upload, a rename, a delete, a new folder, a folder copy and the clean list do, without a rule of their own.
//
// The clipboard is read by a process of its own, as the signed-in user: a program that promised its content and never delivers
// ends nobody's transfer. That process keeps the one picture or text that was read, in its memory and never on the disk, until the
// next copy, CopyKeep, the end of the session, another user at the console, or its own end.
const (
	KnownCopied = "known:copied"

	// CopyKeep: how long a picture or a text can be fetched.
	CopyKeep = 2 * time.Minute
	// CopyReadWait: how long the clipboard may take, with the start of the process that reads it.
	CopyReadWait = 15 * time.Second
	// copyEvery, copyBurst: how often the clipboard is read.
	copyEvery = 2 * time.Second
	copyBurst = 2
	// copyUserEvery: how often it is looked whether the user at the console is still the one it was read for.
	copyUserEvery = 500 * time.Millisecond

	// copiedHead: what stands before the content in the reader's answer: the clipboard's number (4), the kind (1), how many
	// files (4). The service reads this much, and of a picture and a text the size behind it, and copies the rest.
	copiedHead = 9
	// copiedBudget: the reader's whole answer. With the seal (16), the kind (1) and the copy's number (4) in front of the
	// content it is a list like any other (ListBudget), or ingest would cut it off.
	copiedBudget = ListBudget - 64
	copiedMeta   = 8 + 32 // of a picture and a text: size, SHA-256

	copyAny   byte = 1 // the button
	copyGuest byte = 2
	copyDrop  byte = 4 // the worker: nobody may fetch what is kept
)

func digits(s string, most int) bool {
	if s == "" || len(s) > most || s[0] == '0' && s != "0" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CopiedKey: the list word f asks what this copy key copied.
func CopiedKey(f string) (key uint64, ok bool) {
	num, is := strings.CutPrefix(f, KnownCopied+`\`)
	if !is || !digits(num, 16) { // a browser counts to 2^53
		return 0, false
	}
	key, err := strconv.ParseUint(num, 10, 64)
	return key, err == nil
}

// CopiedItem: the picture or the text of copy n.
func CopiedItem(f string) (what byte, n uint32, ok bool) {
	rest, is := strings.CutPrefix(f, KnownCopied+`\`)
	num, kind, _ := strings.Cut(rest, `\`)
	if !is || !digits(num, 9) || num == "0" {
		return 0, 0, false
	}
	switch kind {
	case "picture":
		what = ClipPicture
	case "text":
		what = ClipText
	default:
		return 0, 0, false
	}
	k, _ := strconv.ParseUint(num, 10, 32)
	return what, uint32(k), true
}

// CheckCopiedDownload: "" when name, of size bytes, may be fetched as what the word folder names.
func CheckCopiedDownload(folder, name string, size uint64) string {
	what, _, ok := CopiedItem(folder)
	one, most := ClipPictureName, uint64(MaxClipPicture)
	if what == ClipText {
		one, most = ClipTextName, MaxClipTextBytes
	}
	switch {
	case !ok:
		return RefFolder
	case name != one:
		return RefClipName
	case size == 0 || size > most:
		return RefClipSize
	}
	return ""
}

func isCopied(t Transfer) bool {
	_, _, ok := CopiedItem(t.Folder)
	return ok && t.Dir == Down
}

// copiedAllowed: a copy needs the clipboard's right beside that of files.
func copiedAllowed(t Transfer, r grant.Rights) Result {
	if isCopied(t) && !r.Has(grant.ClipFromPC) {
		return NoRight
	}
	return OK
}

// CopiedTag is the PC's seal on what it says was copied: over the session, the number of the request and its folder word, and
// what follows the seal in the answer (the kind, the copy's number, the content). Its own label: a seal of a request
// (ListTag) is never one of an answer.
func CopiedTag(key []byte, session [16]byte, seq uint64, folder string, said []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("PLFC1"))
	m.Write(session[:])
	m.Write(binary.BigEndian.AppendUint64(nil, seq))
	m.Write(appendStr(nil, folder))
	m.Write(said)
	return m.Sum(nil)[:16]
}

// ---- the worker ----

type copyTurn struct {
	mu   sync.Mutex
	runs bool
	at   []time.Time
}

func (c *copyTurn) take(now time.Time) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs {
		return Busy
	}
	for len(c.at) > 0 && now.Sub(c.at[0]) >= copyBurst*copyEvery {
		c.at = c.at[1:]
	}
	if len(c.at) >= copyBurst {
		return ListCapped
	}
	c.at, c.runs = append(c.at, now), true
	return OK
}

func (c *copyTurn) over() { c.mu.Lock(); c.runs = false; c.mu.Unlock() }

// askedCopied answers a list of the word. The browser's seal, the request's number and the session's files were looked at
// (list). It does so beside the frame loop: a program may take its time to deliver, and nothing else is to wait for it.
func (w *Worker) askedCopied(seq uint64, folder string, reply func(Result, bool, []byte)) bool {
	key, ok := CopiedKey(folder)
	if !ok {
		return false
	}
	r := NoRight
	if w.Rights.Has(grant.ClipFromPC) && w.Copy != nil {
		r = w.copies.take(time.Now())
	}
	if r != OK {
		reply(r, false, nil)
		return true
	}
	go func() {
		r, said := w.readCopied(key)
		w.copies.over() // before the answer: the next question may follow it at once
		if r != OK {
			reply(r, false, nil)
			return
		}
		b := append(CopiedTag(w.InputKey, w.Session, seq, folder, said), said...)
		for ; len(b) > DataMsg; b = b[DataMsg:] {
			reply(OK, true, b[:DataMsg])
		}
		reply(OK, false, b)
	}()
	return true
}

// readCopied: the kind (1), the copy's number (4) and the content.
func (w *Worker) readCopied(key uint64) (Result, []byte) {
	nothing := []byte{CopyNone, 0, 0, 0, 0}
	may := w.Copy(CopyAsk{Step: CopyRead, Key: key})
	if may.R != OK {
		return may.R, nil
	}
	if may.None {
		return OK, nothing
	}
	flags := byte(0)
	if may.Any {
		flags |= copyAny
	}
	if may.Guest {
		flags |= copyGuest
	}
	ms := uint32(max(may.NewFor, 0) / time.Millisecond)
	q := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{flags}, may.Clip), ms)
	r, b := w.Svc.Ask(TCopied, q)
	if r != OK {
		return r, nil
	}
	if len(b) < 4+copiedHead {
		return HelperFailed, nil
	}
	n, b := binary.BigEndian.Uint32(b), b[4:]
	again := w.Copy(CopyAsk{Step: CopyAnswer, Key: key, Locks: may.Locks, Clip: binary.BigEndian.Uint32(b), Copy: n})
	if again.R != OK || again.None {
		w.dropCopy()
		return again.R, nothing
	}
	return OK, append(binary.BigEndian.AppendUint32([]byte{b[4]}, n), b[copiedHead:]...)
}

func (w *Worker) dropCopy() { w.Svc.Ask(TCopied, append([]byte{copyDrop}, make([]byte, 8)...)) }

// mayFetch: the input loop's word, before the first byte of a picture or a text and now and then while it runs. ok for
// every other transfer.
func (w *Worker) mayFetch(t Transfer) Result {
	if !isCopied(t) {
		return OK
	}
	if w.Copy == nil {
		return NoRight
	}
	_, n, _ := CopiedItem(t.Folder)
	switch m := w.Copy(CopyAsk{Step: CopyFetch, Copy: n}); {
	case m.R != OK:
		return m.R
	case m.None:
		return NotFound
	}
	return OK
}

// fetches: what a lock or a hold means for a download that runs. A copy ends with it, before one more byte leaves; a file is
// paused by the lock (pump) and does not mind the hold. The input loop is asked every fetchAsk: a lock that came and went
// between two looks cannot be shorter than the settle time of the hold after it.
type fetches struct {
	w     *Worker
	t     Transfer
	is    bool
	asked time.Time
}

const fetchAsk = 200 * time.Millisecond

func (w *Worker) fetches(t Transfer) *fetches { return &fetches{w: w, t: t, is: isCopied(t)} }

func (f *fetches) may() Result {
	switch {
	case !f.is:
		return OK
	case f.w.desk() != "Default":
		return Locked
	case f.w.Held != nil && f.w.Held():
		return WaitingForClick
	case time.Since(f.asked) < fetchAsk:
		return OK
	}
	r := f.w.mayFetch(f.t)
	f.asked = time.Now()
	return r
}

// ---- the service ----

// copies: the session's one copy. Its lock is taken after Service.mu, never before.
type copies struct {
	mu    sync.Mutex
	last  uint32
	reads *fhelper // the process that is reading now
	busy  bool
	ends  uint64 // how often everything was ended
	kept  *keptCopy
}

type keptCopy struct {
	n       uint32
	what    byte
	size    uint64
	user    string
	session [16]byte
	h       *fhelper
	gone    chan struct{}
	once    sync.Once
}

func (c *keptCopy) end() {
	if c != nil {
		c.once.Do(func() { close(c.gone); c.h.kill() })
	}
}

// endCopies: the session's end, or a lock: what is kept goes, and a reading that runs ends.
func (s *Service) endCopies() {
	c := &s.copies
	c.mu.Lock()
	kept, reads := c.kept, c.reads
	c.kept, c.reads = nil, nil
	c.ends++
	c.mu.Unlock()
	kept.end()
	if reads != nil {
		reads.kill()
	}
}

// copied reads the clipboard for the worker, which asked the input loop whether it may (the service does not know the keys).
// Both rights are looked at here once more. came: when the request came off the pipe.
func (s *Service) copied(v SessionView, p []byte, came time.Time) (Result, []byte) {
	if len(p) != 9 {
		return s.refuse(BadFrame)
	}
	flags, want, newFor := p[0], p[1:5], time.Duration(binary.BigEndian.Uint32(p[5:]))*time.Millisecond
	if flags == copyDrop {
		s.endCopies()
		return OK, nil
	}
	if !v.Rights.Has(grant.ClipFromPC) || flags&^(copyAny|copyGuest) != 0 || v.Rights.Has(grant.Guest) && flags != copyGuest {
		return s.refuse(NoRight) // a guest's is always asked for as one, and never by the button
	}
	if r := s.sameUser(); r != OK {
		return s.refuse(r)
	}
	s.mu.Lock()
	user := s.user
	s.mu.Unlock()
	c := &s.copies
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		return s.refuse(Busy)
	}
	old, ends := c.kept, c.ends
	c.kept, c.busy = nil, true
	c.mu.Unlock()
	old.end() // the next copy
	defer func() { c.mu.Lock(); c.busy, c.reads = false, nil; c.mu.Unlock() }()

	out, in, end, err := s.StartHelper()
	if errors.Is(err, ErrNoUser) {
		return s.refuse(NoUser)
	} else if err != nil {
		s.logf("service: files helper for a copy: %v", err)
		return s.refuse(HelperFailed)
	}
	h := s.watch(out, in, end)
	keep := false
	defer func() {
		if !keep {
			h.kill()
		}
	}()
	c.mu.Lock()
	over := c.ends != ends
	c.reads = h
	c.mu.Unlock()
	if over {
		return s.refuse(SessionEnded)
	}
	r, b := s.askOne(h, HCopied, func() []byte {
		left := uint32(max(newFor-time.Since(came), 0) / time.Millisecond)
		return binary.BigEndian.AppendUint32(append([]byte{flags}, want...), left)
	}, copiedBudget, CopyReadWait-time.Since(came))
	if r != OK {
		return s.refuse(r)
	}
	if len(b) < copiedHead || b[4] == 0 || b[4] > copyKinds {
		return s.refuse(HelperFailed)
	}
	n, kind := uint32(0), b[4]
	switch kind {
	case CopyPicture, CopyText:
		if len(b) != copiedHead+copiedMeta {
			return s.refuse(HelperFailed)
		}
		k := &keptCopy{what: ClipPicture, size: binary.BigEndian.Uint64(b[copiedHead:]), user: user, session: v.Session, h: h, gone: make(chan struct{})}
		if kind == CopyText {
			k.what = ClipText
		}
		c.mu.Lock()
		if c.ends != ends {
			c.mu.Unlock()
			return s.refuse(SessionEnded)
		}
		c.last = c.last%MaxPaste + 1
		k.n, n = c.last, c.last
		c.kept, keep = k, true
		c.mu.Unlock()
		go s.keepCopy(k)
		s.logf("service: copied on this PC, for the technician: a %s, %s", map[byte]string{CopyPicture: "picture", CopyText: "text"}[kind], sizeRange(k.size))
	case CopyFiles:
		s.logf("service: copied on this PC, for the technician: the names of %d files or folders", binary.BigEndian.Uint32(b[5:]))
	}
	if s.OnCopied != nil && (n != 0 || kind == CopyFiles) {
		s.OnCopied()
	}
	return OK, append(binary.BigEndian.AppendUint32(nil, n), b...)
}

// sizeRange: what a log may say of a picture's or a text's size (the server uses the same words).
func sizeRange(n uint64) string {
	switch {
	case n < 100_000:
		return "under 100 KB"
	case n < 1_000_000:
		return "100 KB to 1 MB"
	case n < 10_000_000:
		return "1 to 10 MB"
	}
	return "over 10 MB"
}

// keepCopy ends k when its time is over, when somebody else is at the console, or when its process ended.
func (s *Service) keepCopy(k *keptCopy) {
	over := time.NewTimer(s.copyKeep())
	defer over.Stop()
	look := time.NewTicker(copyUserEvery)
	defer look.Stop()
	for gone := false; !gone; {
		select {
		case <-k.gone:
			return
		case <-over.C:
			gone = true
		case <-k.h.dead:
			gone = true
		case <-look.C:
			gone = s.pasteUser(k.user) != OK
		}
	}
	s.copies.mu.Lock()
	if s.copies.kept == k {
		s.copies.kept = nil
	}
	s.copies.mu.Unlock()
	k.end()
}

func (s *Service) copyKeep() time.Duration {
	if s.CopyKept > 0 {
		return s.CopyKept
	}
	return CopyKeep
}

// openCopy: the copy a signed download names: this session's, the newest, of exactly the size that was sealed, and for the
// user it was read for.
func (s *Service) openCopy(v SessionView, t Transfer) (*keptCopy, Result) {
	what, n, _ := CopiedItem(t.Folder)
	s.copies.mu.Lock()
	k := s.copies.kept
	s.copies.mu.Unlock()
	if k == nil || k.n != n || k.what != what || k.session != v.Session {
		return nil, NotFound
	}
	if t.Size != k.size {
		return nil, SizeChanged
	}
	if s.pasteUser(k.user) != OK {
		return nil, NotFound
	}
	return k, OK
}

func (k *keptCopy) read(s *Service, off uint64, n uint32) (Result, []byte) {
	r, b := s.askOne(k.h, HCopyData, func() []byte {
		return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(nil, off), n)
	}, int(n), s.wait())
	if r == HelperFailed {
		r = NotFound // it was let go of meanwhile
	}
	return r, b
}

// ---- the helper ----

// CopyWant: what the reader is to take.
type CopyWant struct {
	Any   bool // whatever is there
	Guest bool // nothing is said of our own paste
	Clip  uint32
	Newer func() bool // another number than Clip is still this person's copy
}

// Takes: the clipboard, open now, has the number is.
func (w CopyWant) Takes(is uint32) bool {
	return w.Any || is != 0 && (is == w.Clip || w.Newer != nil && w.Newer())
}

// Copied: what was on the clipboard. Data: a picture as PNG, a text as UTF-8. All: how many files, more than Paths maybe.
type Copied struct {
	Clip  uint32
	Kind  byte
	Paths []string
	All   int
	Data  []byte
}

// CopyReader: a Clip that also reads (package inject).
type CopyReader interface {
	Copied(CopyWant) (Copied, error)
}

func (h *helperState) doCopied(typ byte, r *reader) (Result, []byte, bool) {
	from, ok := h.clip.(CopyReader)
	if !ok || typ != HCopied && typ != HCopyData {
		return 0, nil, false
	}
	if typ == HCopyData {
		off, n := r.u64(), uint64(r.u32())
		if r.bad || len(r.b) != 0 || n > BlockMsg {
			return BadFrame, nil, true
		}
		if size := uint64(len(h.copied)); off > size || n > size-off {
			return NotActive, nil, true
		}
		return OK, h.copied[off : off+n], true
	}
	began := time.Now()
	flags, clip, newFor := r.u8(), r.u32(), time.Duration(r.u32())*time.Millisecond
	if r.bad || len(r.b) != 0 {
		return BadFrame, nil, true
	}
	h.copied = nil
	c, err := from.Copied(CopyWant{Any: flags&copyAny != 0, Guest: flags&copyGuest != 0, Clip: clip,
		Newer: func() bool { return time.Since(began) < newFor }})
	if errors.Is(err, clipdata.ErrTooLarge) {
		c, err = Copied{Clip: c.Clip, Kind: CopyTooBig}, nil
	}
	if err != nil {
		if errors.Is(err, clipdata.ErrDesktop) {
			return Locked, nil, true
		}
		return InUse, nil, true
	}
	if c.Kind == CopyNone {
		c = Copied{Kind: CopyNone} // nor its number: the input loop would take it for the proven one
	}
	out := binary.BigEndian.AppendUint32(append(binary.BigEndian.AppendUint32(nil, c.Clip), c.Kind), uint32(c.All))
	switch c.Kind {
	case CopyPicture, CopyText:
		most := MaxClipPicture
		if c.Kind == CopyText {
			most = MaxClipTextBytes
		}
		if len(c.Data) == 0 || len(c.Data) > most {
			return InUse, nil, true
		}
		h.copied = c.Data
		sum := sha256.Sum256(c.Data)
		out = append(binary.BigEndian.AppendUint64(out, uint64(len(c.Data))), sum[:]...)
	case CopyFiles:
		out = append(out, h.describe(c.Paths, c.All, copiedBudget-copiedHead)...)
	}
	return OK, out, true
}

// CopiedFile: one line of the answer. The folder is one of the answer's folders.
type CopiedFile struct {
	Folder   int       `json:"f"`
	Name     string    `json:"n"`
	Dir      bool      `json:"d,omitempty"`
	Size     int64     `json:"s"`
	Modified time.Time `json:"m"`
	Link     bool      `json:"k,omitempty"`
	Cloud    bool      `json:"c,omitempty"`
	// Why: it cannot be brought, by the word of a refused download (network_path: it is on another computer and was not
	// looked at).
	Why string `json:"x,omitempty"`
}

// describeMost: how long the files are looked at, all together. Those that were not reached are only counted.
const describeMost = 5 * time.Second

// describe: each path as a list says a file, looked at as Files looks at it and never followed. A path on the network is
// only read as text: to open it would make this PC sign in to another machine.
func (h *helperState) describe(paths []string, all, budget int) []byte {
	began := time.Now()
	out := struct {
		Folders []string     `json:"dirs"`
		E       []CopiedFile `json:"e"`
		More    int          `json:"more,omitempty"`
	}{[]string{}, []CopiedFile{}, 0}
	at := map[string]int{}
	var d Dir
	var res Result
	open := "\x00"
	defer func() {
		if d != nil {
			d.Close()
		}
	}()
	var list map[string]Entry // of that folder: only a list says whether a file is in the cloud
	left := budget - 128
	for _, p := range paths {
		if len(out.E) == MaxEntries || time.Since(began) > describeMost {
			break
		}
		folder, name := splitPath(p)
		f := CopiedFile{Name: name}
		switch {
		case strings.HasPrefix(folder, `\\`) || strings.HasPrefix(folder, `//`):
			f.Why = NetworkPath.String()
		case name == "": // a whole drive
			f.Dir = true
		default:
			if folder != open {
				if d != nil {
					d.Close()
				}
				d, res = h.resolve(folder)
				open, list = folder, nil
				if res != OK {
					d = nil
				}
			}
			if res != OK {
				f.Why = res.String()
				break
			}
			if list == nil {
				list = map[string]Entry{}
				if es, _, err := d.List(MaxEntries); err == nil {
					for _, e := range es {
						list[e.Name] = e
					}
				}
			}
			info, err := d.ReadItem(name)
			if err != nil {
				f.Why = mapErr(err).String()
				break
			}
			f.Dir, f.Link, f.Size, f.Modified = info.Folder, info.Link, int64(info.Size), fileTime(info.Written)
			if e, ok := list[name]; ok {
				f.Cloud, f.Link = e.Cloud, f.Link || e.Link
			}
		}
		k, had := at[folder]
		cost := 0
		if !had {
			k = len(out.Folders)
			b, _ := json.Marshal(folder)
			cost = len(b) + 1
		}
		f.Folder = k
		b, _ := json.Marshal(f)
		if cost += len(b) + 1; cost > left {
			break
		}
		left -= cost
		if !had {
			at[folder] = k
			out.Folders = append(out.Folders, folder)
		}
		out.E = append(out.E, f)
	}
	out.More = max(all, len(paths)) - len(out.E)
	b, _ := json.Marshal(out)
	return b
}

// fileTime: a raw Windows time (100 ns since 1601).
func fileTime(n uint64) time.Time {
	const to1970 = 116444736000000000
	if n < to1970 {
		return time.Time{}
	}
	n -= to1970
	return time.Unix(int64(n/1e7), int64(n%1e7)*100).UTC()
}

// splitPath: a full path as the folder and the name a download names. `\\?\C:\a` is C:\a.
func splitPath(p string) (folder, name string) {
	if q, long := strings.CutPrefix(p, `\\?\`); long && len(q) > 2 && isDriveLetter(q[0]) && q[1] == ':' {
		p = q
	}
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	if folder, name = p[:i], p[i+1:]; i == 2 && p[1] == ':' {
		folder = p[:3] // C:\
	}
	return folder, name
}
