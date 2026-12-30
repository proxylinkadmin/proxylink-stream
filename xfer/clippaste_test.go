// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
	"github.com/proxylinkadmin/proxylink-stream/grant"
)

const clipDisk = `C:\Users\anna\AppData\Local`

// fakeClip: the user's clipboard, which outlives the helpers.
type fakeClip struct {
	mu   sync.Mutex
	what string // "files", "picture", "text", "other", ""
	got  []string
	mark [16]byte
	puts int
	fail error
}

func (c *fakeClip) put(what string, got []string, mark [16]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	c.what, c.got, c.mark, c.puts = what, got, mark, c.puts+1
	return nil
}
func (c *fakeClip) Files(p []string, m [16]byte) error { return c.put("files", p, m) }
func (c *fakeClip) Picture(b []byte, m [16]byte) error {
	return c.put("picture", []string{string(b)}, m)
}
func (c *fakeClip) Text(b []byte, m [16]byte) error { return c.put("text", []string{string(b)}, m) }
func (c *fakeClip) Ours(m [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.what != "" && c.mark == m
}
func (c *fakeClip) Empty(m [16]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mark == m {
		c.what, c.got, c.mark = "", nil, [16]byte{}
	}
	return nil
}
func (c *fakeClip) EmptyLost(live [][16]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	if c.mark != ([16]byte{}) && !slices.Contains(live, c.mark) {
		c.what, c.got, c.mark = "", nil, [16]byte{}
	}
	return nil
}
func (c *fakeClip) now() (string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.what, c.got
}
func (c *fakeClip) userCopies() { c.put("other", []string{"theirs"}, [16]byte{}) }

type pasteRig struct {
	*rig
	clip *fakeClip
	user string
	umu  sync.Mutex
}

func (p *pasteRig) setUser(u string) { p.umu.Lock(); p.user = u; p.umu.Unlock() }

// newPasteRig: a started rig whose session may paste files, with a clipboard.
func newPasteRig(t *testing.T, rights grant.Rights) *pasteRig {
	t.Helper()
	p := pasteRigOff(t, rights)
	p.start()
	p.svc.PasteKeep = 50 * time.Millisecond
	p.svc.HelperWait = 3 * time.Second // the rig's 300 ms are too short for 3 MB on a busy machine
	p.svc.User = func() (string, error) {
		p.umu.Lock()
		defer p.umu.Unlock()
		if p.user == "" {
			return "", ErrNoUser
		}
		return p.user, nil
	}
	return p
}

// pasteRigOff: the same, not started.
func pasteRigOff(t *testing.T, rights grant.Rights) *pasteRig {
	t.Helper()
	p := &pasteRig{rig: newRig(t), clip: &fakeClip{}, user: "S-anna"}
	p.fs.Mkdir(clipDisk)
	p.fs.KnownF[knownLocalData] = clipDisk
	p.rights = rights
	p.auth.OpenSession(p.sid, SessRow{Device: device, Link: p.link, User: "u1", Team: "t1", Rights: rights})
	p.helperFn = func(r io.Reader, w io.Writer) { ServeHelperClip(r, w, p.fs, p.clip) }
	return p
}

const mayPaste = grant.View | grant.Input | grant.Files | grant.ClipToPC

func (p *pasteRig) dir(n int) string {
	return fmt.Sprintf(`%s\ProxyLink\Clipboard\%s\%d`, clipDisk, sessionName(p.sid), n)
}

func (p *pasteRig) send(n int, sub, name string, data []byte) Result {
	p.t.Helper()
	_, r := p.upload(data, upOpts{folder: fmt.Sprintf(`%s\%d%s`, KnownClipboard, n, sub), name: name})
	return r
}

func (p *pasteRig) mustSend(n int, sub, name string, data []byte) {
	p.t.Helper()
	if r := p.send(n, sub, name, data); r != OK {
		p.t.Fatalf("%s: %s", name, r)
	}
}

func (p *pasteRig) want(r Result, what byte, n, count uint32) {
	p.t.Helper()
	if got := p.svc.SetClipboard(p.sid, what, n, count); got != r {
		p.t.Fatalf("SetClipboard(%d, %d, %d): %s, want %s", what, n, count, got, r)
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never: " + what)
}

func TestAPasteOfFiles(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	a, b := randBytes(3<<20+5), []byte{}
	p.mustSend(7, "", "Τιμολόγιο.pdf", a)
	p.mustSend(7, "", "empty.txt", b)
	if r := p.send(7, "", "EMPTY.txt", []byte("other")); r != Exists {
		t.Fatalf("a second file of the same name: %s", r)
	}
	p.want(NotFound, ClipFiles, 7, 3) // the page counts what arrived
	p.want(NotFound, ClipFiles, 7, 1)
	p.want(NotFound, ClipFiles, 7, 0)
	p.want(NotFound, ClipFiles, 8, 2)
	p.want(NotFound, ClipPicture, 7, 2)
	p.want(OK, ClipFiles, 7, 2)
	what, got := p.clip.now()
	if want := []string{p.dir(7) + `\Τιμολόγιο.pdf`, p.dir(7) + `\empty.txt`}; what != "files" || !reflect.DeepEqual(got, want) {
		t.Fatalf("%s %q", what, got)
	}
	if on, _ := p.fs.Get(got[0]); !bytes.Equal(on, a) || p.fs.Hidden(got[0]) {
		t.Error("the file is not the file sent, or hidden")
	}
	if m, _ := p.fs.Stream(got[0], "Zone.Identifier"); string(m) != MotW {
		t.Error("no internet mark")
	}
	if p.fs.WroteUnmarked != 0 {
		t.Error("written before its mark")
	}
	// again: it is still there, so nothing is put a second time; somebody else's copy in between: put again
	p.want(OK, ClipFiles, 7, 2)
	if p.clip.puts != 1 {
		t.Errorf("%d puts", p.clip.puts)
	}
	p.clip.userCopies()
	p.want(OK, ClipFiles, 7, 2)
	// a file the user changed or deleted: the PC does not have the paste any more
	p.fs.Put(got[1], []byte("longer"))
	p.want(NotFound, ClipFiles, 7, 2)
	if text := p.auth.AuditText(); !strings.Contains(text, "in the clipboard") || strings.Contains(text, `\`) || strings.Contains(text, "known:") {
		t.Errorf("the record:\n%s", text)
	}
}

func TestAPictureAndATextLeaveNoFile(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	for i, c := range []struct {
		what      byte
		sub, name string
		kind      string
	}{{ClipPicture, `\picture`, ClipPictureName, "picture"}, {ClipText, `\text`, ClipTextName, "text"}} {
		n := i + 1
		data := randBytes(600_000)
		p.mustSend(n, c.sub, c.name, data)
		for _, f := range p.fs.Paths() {
			if !strings.HasSuffix(f, PartSuffix) {
				t.Errorf("it has a name: %s", f)
			}
		}
		p.want(OK, c.what, uint32(n), 1)
		if what, got := p.clip.now(); what != c.kind || got[0] != string(data) {
			t.Fatalf("on the clipboard: %s", what)
		}
		if left := p.fs.Paths(); len(left) != 0 {
			t.Errorf("left on the disk: %q", left)
		}
		p.want(OK, c.what, uint32(n), 1) // it is still there
		p.clip.userCopies()
		p.want(NotFound, c.what, uint32(n), 1) // gone: the page sends it again
	}
}

// What the clipboard refuses for good is not kept; what may do later is.
func TestThePasteThatCannotBePut(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	p.mustSend(1, `\picture`, ClipPictureName, []byte("no picture"))
	p.clip.fail = errors.New("held by another program")
	p.want(InUse, ClipPicture, 1, 1)
	p.clip.fail = clipdata.ErrDesktop // a lock came while the picture was unpacked: the next Ctrl+V may do
	p.want(Locked, ClipPicture, 1, 1)
	p.clip.fail = clipdata.ErrTooLarge
	p.want(TooBig, ClipPicture, 1, 1)
	p.clip.fail = nil
	p.want(NotFound, ClipPicture, 1, 1)
	p.mustSend(2, `\text`, ClipTextName, []byte("\xff"))
	p.clip.fail = clipdata.ErrText
	p.want(Fields, ClipText, 2, 1)
	if left := p.fs.Paths(); len(left) != 0 {
		t.Errorf("left on the disk: %q", left)
	}
}

func TestAPasteNeedsBothRightsAndNoGuest(t *testing.T) {
	for name, r := range map[string]grant.Rights{"no clipboard": grant.View | grant.Input | grant.Files, "from the PC only": grant.View | grant.Input | grant.Files | grant.ClipFromPC,
		"a guest": mayPaste | grant.Guest} {
		tr := Transfer{Folder: `known:clipboard\1`, Name: "a", Dir: Up}
		if pasteAllowed(tr, r) != NoRight {
			t.Errorf("%s: allowed", name)
		}
		tr.Folder = KnownDownloads
		if pasteAllowed(tr, r) != OK {
			t.Errorf("%s: an ordinary upload is judged by it", name)
		}
	}
	// both the worker and the service ask, whatever the server signed
	p := newPasteRig(t, grant.View|grant.Input|grant.Files)
	wire := Transfer{Device: device, Link: p.link, Session: p.sid, ID: 901, Dir: Up, Folder: `known:clipboard\1`, Name: "a.txt", Size: 1, Cap: MaxCap}.Sign(p.gpriv)
	if r, _ := p.svc.Handle(TTransfer, wire); r != NoRight {
		t.Errorf("the service: %s", r)
	}
	made := func(p *pasteRig) bool { return len(p.fs.Paths()) != 0 || p.fs.Has(clipDisk+`\ProxyLink`) }
	q := pasteRigOff(t, grant.View|grant.Input|grant.Files)
	ch := q.hostile() // in ingest's place: the page hears only of what it asked for
	q.srvConn.Write(FTransfer, Transfer{Device: device, Link: q.link, Session: q.sid, ID: 902, Dir: Up, Folder: `known:clipboard\1`, Name: "a.txt", Size: 1, Cap: MaxCap}.Sign(q.gpriv))
	expectEnd(t, ch, NoRight)
	if made(p) || made(q) {
		t.Error("something was made")
	}
}

// The end of the session: what is ours goes off the clipboard at once, the folder later; what is not ours stays.
func TestTheEndOfAPaste(t *testing.T) {
	for _, theirs := range []bool{false, true} {
		p := newPasteRig(t, mayPaste)
		p.mustSend(1, "", "a.txt", []byte("one"))
		p.want(OK, ClipFiles, 1, 1)
		// Files go to somebody else: nothing changes, and the last step still works
		p.svc.End(true)
		if what, _ := p.clip.now(); what != "files" {
			t.Fatal("the end of Files emptied the clipboard")
		}
		p.want(OK, ClipFiles, 1, 1)
		if theirs {
			p.clip.userCopies()
		}
		p.svc.EndPastes(p.sid)
		want := ""
		if theirs {
			want = "other"
		}
		eventually(t, "the clipboard is as it should be", func() bool { w, _ := p.clip.now(); return w == want })
		eventually(t, "the folder goes", func() bool { return !p.fs.Has(p.dir(1)) && len(p.fs.Paths()) == 0 })
		p.want(NotFound, ClipFiles, 1, 1)
		eventually(t, "no helper is left", func() bool { p.svc.mu.Lock(); defer p.svc.mu.Unlock(); return p.svc.help == nil })
		if w, _ := p.clip.now(); w != want {
			t.Errorf("the clipboard: %q", w)
		}
		p.svc.EndPastes(p.sid) // twice is nothing
	}
}

func TestAnOlderPasteGoesLater(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	p.svc.PasteKeep = 300 * time.Millisecond
	p.mustSend(1, "", "a.txt", []byte("one"))
	p.want(OK, ClipFiles, 1, 1)
	p.mustSend(2, "", "b.txt", []byte("two"))
	p.want(OK, ClipFiles, 2, 1)
	if !p.fs.Has(p.dir(1)) {
		t.Fatal("gone at once: a program may still be copying")
	}
	p.want(NotFound, ClipFiles, 1, 1) // it is about to go
	eventually(t, "the older folder goes", func() bool { return !p.fs.Has(p.dir(1)) })
	if !p.fs.Has(p.dir(2)) {
		t.Error("the newer one went too")
	}
}

// Another Windows user signs in: neither the clipboard nor the disk of anybody is touched for the first one's paste.
func TestAPasteIsOneUsers(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	p.mustSend(1, "", "a.txt", []byte("one"))
	p.setUser("S-boris")
	p.want(NotFound, ClipFiles, 1, 1)
	p.setUser("")
	p.want(NoUser, ClipFiles, 1, 1)
	p.setUser("S-boris")
	starts := len(p.helperEnd)
	p.svc.EndPastes(p.sid)
	time.Sleep(200 * time.Millisecond)
	p.helperMu.Lock()
	defer p.helperMu.Unlock()
	if len(p.helperEnd) != starts || p.clip.puts != 0 {
		t.Error("a helper was started as somebody else")
	}
}

// A part never outlives its helper: nothing of a paste is resumed, kept for the server's list, or found later.
func TestAnUnfinishedPasteLeavesNothing(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	p.upload(randBytes(4<<20), upOpts{folder: `known:clipboard\3`, name: "big.bin", stopAt: 2 << 20})
	eventually(t, "the part is there", func() bool { return len(p.fs.Paths()) == 1 })
	p.pcConn.Close() // a network drop
	eventually(t, "the part is gone", func() bool { return len(p.fs.Paths()) == 0 })
	p.svc.mu.Lock()
	defer p.svc.mu.Unlock()
	if len(p.svc.kept) != 0 {
		t.Error("a part of a paste is kept")
	}
	if p.svc.SetClipboard(p.sid, ClipFiles, 3, 1) != NotFound {
		t.Error("half a file was put")
	}
}

// ---- the helper alone ----

func pasteHelper(t *testing.T) (*helperState, *MemFS, *fakeClip) {
	t.Helper()
	fs, clip := newRig(t).fs, &fakeClip{}
	fs.Mkdir(clipDisk)
	fs.KnownF[knownLocalData] = clipDisk
	return &helperState{fs: fs, clip: clip}, fs, clip
}

func TestThePasteFolderIsNeverALink(t *testing.T) {
	sess := [16]byte{1, 2}
	for _, at := range []string{`\ProxyLink`, `\ProxyLink\Clipboard`, `\ProxyLink\Clipboard\0102000000000000`, `\ProxyLink\Clipboard\0102000000000000\1`} {
		h, fs, _ := pasteHelper(t)
		fs.Mkdir((clipDisk + at)[:strings.LastIndex(clipDisk+at, `\`)])
		fs.Aliases[clipDisk+at] = `C:\Windows\System32`
		if r := h.openPaste(sess, 1, ClipFiles, "a.txt", 1); r != FolderIsALink {
			t.Errorf("%s: %s", at, r)
		}
		h, fs, _ = pasteHelper(t)
		fs.Mkdir((clipDisk + at)[:strings.LastIndex(clipDisk+at, `\`)])
		fs.Put(clipDisk+at, []byte("a file"))
		if r := h.openPaste(sess, 1, ClipFiles, "a.txt", 1); r != NotAFolder {
			t.Errorf("a file at %s: %s", at, r)
		}
	}
	h, fs, _ := pasteHelper(t)
	fs.Volumes['C'].Remote = true
	if r := h.openPaste(sess, 1, ClipFiles, "a.txt", 1); r != NetworkPath {
		t.Errorf("on a share: %s", r)
	}
}

// Cleaning takes what lies directly in a paste's folder and never goes deeper or through a link.
func TestCleaningAPaste(t *testing.T) {
	sess := [16]byte{1, 2}
	h, fs, _ := pasteHelper(t)
	base := clipDisk + `\ProxyLink\Clipboard\` + sessionName(sess)
	fs.Mkdir(base + `\1`)
	fs.Mkdir(base + `\2\theirs`)
	fs.Put(base+`\1\a.txt`, nil)
	fs.Put(base+`\2\b.txt`, nil)
	fs.Put(base+`\2\theirs\work.doc`, nil)
	fs.Put(`C:\Users\anna\Documents\mine.doc`, nil)
	fs.Aliases[base+`\1\link`] = `C:\Users\anna\Documents`
	if r := h.cleanPaste(sess, 1); r != OK || fs.Has(base+`\1`) {
		t.Errorf("paste 1: %s", r)
	}
	if r := h.cleanPaste(sess, 0); r == OK {
		t.Errorf("paste 2 has a folder of the user's in it: %s", r)
	}
	if got := strings.Join(fs.Paths(), "|"); got != base+`\2\theirs\work.doc|C:\Users\anna\Documents\mine.doc` && got != `C:\Users\anna\Documents\mine.doc|`+base+`\2\theirs\work.doc` {
		t.Errorf("left: %s", got)
	}
	if r := h.cleanPaste([16]byte{9}, 0); r != NotFound {
		t.Errorf("a session that made nothing: %s", r)
	}
}

// Without a clipboard (the view-only build), and for frames that are not whole, the helper does nothing.
func TestTheHelperRefusesAPasteItCannotDo(t *testing.T) {
	h, fs, clip := pasteHelper(t)
	open := append(append(binary.BigEndian.AppendUint32(make([]byte, 16), 1), ClipFiles), appendItem(nil, pasteItem{"a.txt", 1})...)
	for typ, p := range map[byte][]byte{HClipOpen: open, HClipNames: {0, 0, 0, 0, 0, 0}, HClipPut: make([]byte, 41), HClipEmpty: make([]byte, 16), HClipClean: make([]byte, 20)} {
		if r, _ := h.do(typ, append(append([]byte{}, p...), 0)); r != BadFrame {
			t.Errorf("%c with a byte too many: %s", typ, r)
		}
		if r, _ := h.do(typ, p[:len(p)-1]); r != BadFrame {
			t.Errorf("%c cut short: %s", typ, r)
		}
		if r, _ := (&helperState{fs: fs}).do(typ, p); r != BadFrame {
			t.Errorf("%c with no clipboard: %s", typ, r)
		}
	}
	if len(fs.Paths()) != 0 || clip.puts != 0 {
		t.Error("something was done")
	}
	for _, c := range []struct {
		what byte
		name string
	}{{0, "a.txt"}, {4, "a.txt"}, {ClipPicture, "a.txt"}, {ClipFiles, `..\a`}, {ClipFiles, "a\u202Eb.txt"}} {
		if r := h.openPaste([16]byte{1}, 1, c.what, c.name, 1); r != Fields {
			t.Errorf("%d %s: %s", c.what, c.name, r)
		}
	}
	if r := h.openPaste([16]byte{1}, 0, ClipFiles, "a.txt", 1); r != Fields {
		t.Errorf("paste 0: %s", r)
	}
}

// The session ends in the moment between the helper's yes and our record of the paste: whoever ended it found no record, so
// the paste is ended here. Without that it lies there until the service ends.
func TestASessionThatEndsWhileItsPasteBegins(t *testing.T) {
	p := newPasteRig(t, mayPaste)
	p.svc.pastes.mu.Lock() // the record waits
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		p.upload([]byte("one"), upOpts{folder: KnownClipboard + `\1`, name: "a.txt"})
	}()
	is := func(f func() bool) func() bool {
		return func() bool { p.svc.mu.Lock(); defer p.svc.mu.Unlock(); return f() }
	}
	eventually(t, "the helper has opened it", is(func() bool { return p.svc.up != nil }))
	ended := make(chan struct{})
	go func() { defer close(ended); p.svc.End(false) }()
	eventually(t, "the session is over", is(func() bool { return p.svc.session != p.sid }))
	p.svc.pastes.mu.Unlock()
	<-ended
	<-sent
	eventually(t, "its folder is gone", func() bool { return !p.fs.Has(p.dir(1)) })
	if p.svc.pastesOf(p.sid) != nil {
		t.Error("there is still a record of it")
	}
}

// Explorer takes no path over 259 characters: a name that would lie there and could not be pasted is refused when it is sent.
func TestANameTooLongToPasteIsRefused(t *testing.T) {
	h, fs, _ := pasteHelper(t)
	at := fmt.Sprintf(`%s\ProxyLink\Clipboard\%s\1\`, clipDisk, sessionName([16]byte{1}))
	most := MaxFilePathUnits - len(at) - len(PartSuffix)
	for n, want := range map[int]Result{most: OK, most + 1: PathTooLong} {
		if r := h.openPaste([16]byte{1}, 1, ClipFiles, strings.Repeat("n", n-4)+".txt", 1); r != want {
			t.Errorf("a path of %d: %s, want %s", len(at)+n, r, want)
		}
		h.closeAll()
	}
	if MaxFilePathUnits > 259 {
		t.Error("Explorer's limit")
	}
	_ = fs
}
