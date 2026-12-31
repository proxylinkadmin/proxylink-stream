// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/clipdata"
	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// What is copied on the PC, from the browser's sealed question to the bytes: the real service, helper and worker, ingest's
// model between. The input loop's own rules are in streamer/copied_test.go; here it says yes unless a test says otherwise.

const mayCopy = grant.View | grant.Input | grant.Files | grant.ClipFromPC

// copyClip: a clipboard that is read. Each reader has its own process, as on a PC.
type copyClip struct {
	fakeClip
	cmu   sync.Mutex
	has   Copied
	fails error
	slow  func() // while it is read
	wants []CopyWant
	opens atomic.Int32
}

func (c *copyClip) Copied(w CopyWant) (Copied, error) {
	c.opens.Add(1)
	c.cmu.Lock()
	slow, has, err := c.slow, c.has, c.fails
	c.wants = append(c.wants, w)
	c.cmu.Unlock()
	if slow != nil {
		slow()
	}
	if err == nil && !w.Takes(has.Clip) {
		return Copied{Clip: has.Clip, Kind: CopyNone}, nil
	}
	return has, err
}

func (c *copyClip) set(f func()) { c.cmu.Lock(); f(); c.cmu.Unlock() }

type copyRig struct {
	*pasteRig
	clip   *copyClip
	seq    uint64
	may    func(CopyAsk) CopyMay
	asks   []CopyAsk
	amu    sync.Mutex
	starts atomic.Int32
	nudges atomic.Int32
}

func newCopyRig(t *testing.T, rights grant.Rights) *copyRig {
	t.Helper()
	t.Parallel()
	c := &copyRig{pasteRig: pasteRigOff(t, rights), clip: &copyClip{has: Copied{Clip: 9, Kind: CopyText, Data: []byte("a long text")}}}
	c.helperFn = func(r io.Reader, w io.Writer) {
		c.starts.Add(1)
		ServeHelperClip(r, w, c.fs, c.clip)
	}
	c.rig.copy = func(q CopyAsk) CopyMay {
		c.amu.Lock()
		defer c.amu.Unlock()
		c.asks = append(c.asks, q)
		if c.may != nil {
			return c.may(q)
		}
		return CopyMay{Any: q.Key == 0, Clip: 9}
	}
	c.start()
	c.svc.HelperWait = 3 * time.Second
	c.svc.OnCopied = func() { c.nudges.Add(1) }
	c.svc.User = func() (string, error) {
		c.umu.Lock()
		defer c.umu.Unlock()
		if c.user == "" {
			return "", ErrNoUser
		}
		return c.user, nil
	}
	return c
}

type said struct {
	r       Result
	kind    byte
	n       uint32
	size    uint64
	sum     [32]byte
	content []byte
}

func (c *copyRig) ask(key uint64) said {
	c.t.Helper()
	c.seq++
	folder := fmt.Sprintf(`known:copied\%d`, key)
	r, b := c.list(c.seq, folder, c.inputKey)
	if r == ListCapped {
		time.Sleep(copyEvery)
		return c.ask(key)
	}
	if r != OK {
		if len(b) != 0 {
			c.t.Fatalf("%s with %d bytes", r, len(b))
		}
		return said{r: r}
	}
	if len(b) > ListBudget || !bytes.Equal(b[:16], CopiedTag(c.inputKey, c.sid, c.seq, folder, b[16:])) {
		c.t.Fatalf("%d bytes, or the seal is not good", len(b))
	}
	s := said{r: r, kind: b[16], n: binary.BigEndian.Uint32(b[17:]), content: b[21:]}
	if s.kind == CopyPicture || s.kind == CopyText {
		s.size = binary.BigEndian.Uint64(s.content)
		copy(s.sum[:], s.content[8:])
	}
	return s
}

func (c *copyRig) must(key uint64, kind byte) said {
	c.t.Helper()
	s := c.ask(key)
	if s.r != OK || s.kind != kind {
		c.t.Fatalf("%s, kind %d, want kind %d", s.r, s.kind, kind)
	}
	return s
}

func (c *copyRig) fetch(s said) (Result, []byte) {
	c.t.Helper()
	sub, name := "text", ClipTextName
	if s.kind == CopyPicture {
		sub, name = "picture", ClipPictureName
	}
	_, r, b := c.download(fmt.Sprintf(`known:copied\%d\%s`, s.n, sub), name, s.size)
	return r, b
}

func (c *copyRig) gone(what string, s said) {
	c.t.Helper()
	if r, b := c.fetch(s); r != NotFound || len(b) != 0 {
		c.t.Fatalf("%s: %s, %d bytes", what, r, len(b))
	}
}

func (c *copyRig) kept() bool {
	c.svc.copies.mu.Lock()
	defer c.svc.copies.mu.Unlock()
	return c.svc.copies.kept != nil
}

func TestACopiedTextAndPictureArrive(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	files := strings.Join(c.fs.Paths(), "\n")
	for _, k := range []Copied{{Clip: 9, Kind: CopyText, Data: randBytes(3_000_000)}, {Clip: 9, Kind: CopyPicture, Data: randBytes(5 << 20)}} {
		c.clip.set(func() { c.clip.has = k })
		s := c.must(4, k.Kind)
		if s.size != uint64(len(k.Data)) || s.sum != sha256.Sum256(k.Data) || s.n == 0 {
			t.Fatalf("size %d, number %d, or another fingerprint", s.size, s.n)
		}
		for i := 0; i < 2; i++ { // it may be fetched again
			if r, b := c.fetch(s); r != OK || !bytes.Equal(b, k.Data) {
				t.Fatalf("%s, %d bytes", r, len(b))
			}
		}
	}
	if strings.Join(c.fs.Paths(), "\n") != files {
		t.Error("something was written to the PC's disk")
	}
	if c.nudges.Load() != 2 {
		t.Errorf("the notice was opened %d times, want 2", c.nudges.Load())
	}
}

// The clipboard has something else by the time it is fetched: the copy that was sealed comes.
func TestTheSealedCopyIsWhatComes(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	one := c.must(4, CopyText)
	c.clip.set(func() { c.clip.has = Copied{Clip: 10, Kind: CopyText, Data: []byte("another secret")} })
	if r, b := c.fetch(one); r != OK || string(b) != "a long text" {
		t.Fatalf("%s %q", r, b)
	}
	other := one
	if other.size++; true {
		if r, _ := c.fetch(other); r != SizeChanged {
			t.Fatalf("another size than the sealed one: %s", r)
		}
	}
	if other = one; true {
		other.n++
		c.gone("a number that was never given", other)
	}
	if other = one; true {
		other.kind = CopyPicture
		c.gone("another kind", other)
	}
}

func TestWhatElseIsCopied(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	for _, k := range []byte{CopyNone, CopyProgram, CopyOurs} {
		c.clip.set(func() { c.clip.has = Copied{Clip: 9, Kind: k} })
		if s := c.must(4, k); s.n != 0 || len(s.content) != 0 {
			t.Fatalf("kind %d: number %d, %d bytes", k, s.n, len(s.content))
		}
	}
	c.clip.set(func() { c.clip.fails = clipdata.ErrTooLarge })
	c.must(4, CopyTooBig)
	c.clip.set(func() { c.clip.fails = clipdata.ErrDesktop })
	if s := c.ask(4); s.r != Locked {
		t.Fatalf("the desktop, right before it is opened: %s", s.r)
	}
	c.clip.set(func() { c.clip.fails = errors.New("somebody has it open") })
	if s := c.ask(4); s.r != InUse {
		t.Fatalf("in use: %s", s.r)
	}
	if c.kept() || c.nudges.Load() != 0 {
		t.Error("something is kept, or the notice opened, for nothing")
	}
}

// The number of a clipboard that was not taken is not said: the input loop would take it for the proven one.
func TestANumberThatWasNotTakenIsNotSaid(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	c.clip.set(func() { c.clip.has.Clip = 12 })
	c.must(4, CopyNone)
	c.amu.Lock()
	defer c.amu.Unlock()
	if len(c.asks) != 2 || c.asks[1].Step != CopyAnswer || c.asks[1].Clip != 0 {
		t.Fatalf("%+v", c.asks)
	}
}

func TestTheReaderIsToldTheProof(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	c.may = func(CopyAsk) CopyMay { return CopyMay{Clip: 9, NewFor: 700 * time.Millisecond} }
	c.clip.set(func() { c.clip.has.Clip = 12 })
	c.must(4, CopyText) // soon after the key
	c.clip.set(func() { c.clip.slow = func() { time.Sleep(900 * time.Millisecond) } })
	c.must(4, CopyNone) // later
	c.may = func(CopyAsk) CopyMay { return CopyMay{Any: true} }
	c.must(0, CopyText)
	c.clip.set(func() { c.clip.has.Clip = 0 })
	c.may = nil
	c.must(4, CopyNone) // no number is no proof
}

// ---- both rights, at the worker and at the service ----

func TestOnlyOneOfTheTwoRights(t *testing.T) {
	for _, c := range []struct {
		name            string
		worker, service grant.Rights
	}{{"the worker knows it", mayCopy &^ grant.ClipFromPC, mayCopy}, {"the service knows it", mayCopy, mayCopy &^ grant.ClipFromPC},
		{"no files at the service", mayCopy, mayCopy &^ grant.Files}} {
		t.Run(c.name, func(t *testing.T) {
			r := newCopyRig(t, mayCopy)
			r.worker.Rights = c.worker
			r.svc.View = func() (SessionView, bool) {
				return SessionView{Session: r.sid, Link: r.link, Rights: c.service, Live: true}, true
			}
			if s := r.ask(4); s.r != NoRight || r.clip.opens.Load() != 0 || r.starts.Load() != 0 {
				t.Fatalf("the question: %s, %d readings", s.r, r.clip.opens.Load())
			}
			if res, b := r.fetch(said{kind: CopyText, n: 1, size: 5}); res != NoRight || len(b) != 0 {
				t.Fatalf("the bytes: %s", res)
			}
		})
	}
}

func TestAGuestIsAlwaysAskedForAsOne(t *testing.T) {
	c := newCopyRig(t, mayCopy|grant.Guest)
	c.may = func(CopyAsk) CopyMay { return CopyMay{Any: true} } // a worker that forgets it
	if s := c.ask(0); s.r != NoRight {
		t.Fatalf("the button: %s", s.r)
	}
	c.may = func(CopyAsk) CopyMay { return CopyMay{Clip: 9} }
	if s := c.ask(4); s.r != NoRight || c.clip.opens.Load() != 0 {
		t.Fatalf("not said to be a guest's: %s", s.r)
	}
	c.may = func(CopyAsk) CopyMay { return CopyMay{Clip: 9, Guest: true} }
	c.must(4, CopyText)
	if c.clip.set(func() {}); !c.clip.wants[0].Guest {
		t.Fatal("the reader is not told")
	}
}

// ---- the input loop's three looks, as the worker obeys them ----

func TestTheWorkerObeysEveryLook(t *testing.T) {
	for _, word := range []Result{Locked, WaitingForClick, SessionEnded} {
		for _, step := range []byte{CopyRead, CopyAnswer, CopyFetch} {
			t.Run(fmt.Sprintf("%s at %d", word, step), func(t *testing.T) {
				c := newCopyRig(t, mayCopy)
				c.may = func(q CopyAsk) CopyMay {
					if q.Step == step {
						return CopyMay{R: word}
					}
					return CopyMay{Clip: 9}
				}
				s := c.ask(4)
				if step == CopyFetch {
					if r, b := c.fetch(s); r != word || len(b) != 0 {
						t.Fatalf("%s, %d bytes", r, len(b))
					}
					return
				}
				if s.r != word || (c.clip.opens.Load() > 0) != (step == CopyAnswer) || c.kept() {
					t.Fatalf("%s, %d readings, kept: %v", s.r, c.clip.opens.Load(), c.kept())
				}
			})
		}
	}
}

func TestAWorkerWithoutTheInputLoopGivesNothing(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	c.worker.Copy = nil
	if s := c.ask(4); s.r != NoRight || c.clip.opens.Load() != 0 {
		t.Fatal(s.r)
	}
}

// ---- the seal ----

func TestTheSealIsOverEverything(t *testing.T) {
	key, session := randBytes(32), [16]byte{1}
	body := append([]byte{CopyText, 0, 0, 0, 5}, randBytes(40)...)
	tag := CopiedTag(key, session, 7, `known:copied\4`, body)
	for i := range body {
		b := bytes.Clone(body)
		if b[i] ^= 1; bytes.Equal(tag, CopiedTag(key, session, 7, `known:copied\4`, b)) {
			t.Fatalf("byte %d is not under the seal", i)
		}
	}
	for what, other := range map[string][]byte{"the key": CopiedTag(randBytes(32), session, 7, `known:copied\4`, body), "the session": CopiedTag(key, [16]byte{2}, 7, `known:copied\4`, body),
		"the request": CopiedTag(key, session, 8, `known:copied\4`, body), "the word": CopiedTag(key, session, 7, `known:copied\5`, body)} {
		if bytes.Equal(tag, other) {
			t.Errorf("%s is not under the seal", what)
		}
	}
	word := `known:copied\4`
	if long := string([]byte{0, byte(len(word))}) + word; bytes.Equal(CopiedTag(key, session, 7, word, nil), ListTag(key, session, 7, long)) {
		t.Error("the seal of a request is one of an answer")
	}
}

func TestAQuestionNeedsTheBrowsersSeal(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	if r, b := c.list(1, `known:copied\4`, randBytes(32)); r != BadMAC || len(b) != 0 || c.clip.opens.Load() != 0 {
		t.Fatal(r)
	}
	c.must(4, CopyText)
	if r, _ := c.list(1, `known:copied\4`, c.inputKey); r != Replayed {
		t.Fatalf("the same question again: %s", r)
	}
	if r, _ := c.list(2, `known:copied\4\text`, c.inputKey); r == OK {
		t.Fatal("a download's word is listed")
	}
}

// ---- the ends ----

func TestTheEndsOfAKeptCopy(t *testing.T) {
	for _, e := range []struct {
		name string
		end  func(*copyRig)
	}{
		{"the next copy", func(c *copyRig) { c.must(4, CopyText) }},
		{"the next copy, of nothing", func(c *copyRig) { c.clip.set(func() { c.clip.has.Kind = CopyNone }); c.must(4, CopyNone) }},
		{"its time", func(c *copyRig) {}},
		{"another user", func(c *copyRig) { c.setUser("S-maria") }},
		{"nobody at the console", func(c *copyRig) { c.setUser("") }},
		{"its process", func(c *copyRig) { c.svc.copies.kept.h.kill() }},
		{"a word of the worker", func(c *copyRig) { c.worker.dropCopy() }},
		{"the session's end", func(c *copyRig) { c.svc.End(false) }},
	} {
		t.Run(e.name, func(t *testing.T) {
			c := newCopyRig(t, mayCopy)
			if e.name == "its time" {
				c.svc.CopyKept = 400 * time.Millisecond
			}
			s := c.must(4, CopyText)
			c.svc.copies.mu.Lock()
			k := c.svc.copies.kept
			c.svc.copies.mu.Unlock()
			if k == nil {
				t.Fatal("nothing is kept: this tests nothing")
			}
			e.end(c)
			select {
			case <-k.h.dead:
			case <-time.After(5 * time.Second):
				t.Fatal("the process with the copy still runs")
			}
			eventually(t, "it is let go of", func() bool { c.svc.copies.mu.Lock(); defer c.svc.copies.mu.Unlock(); return c.svc.copies.kept != k })
			if e.name == "the session's end" {
				return
			}
			c.setUser("S-anna")
			c.gone("it", s)
		})
	}
}

// The clipboard is still being read when the session ends: that process ends, and nothing is kept.
func TestAReadingEndsWithTheSession(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	began, let := make(chan struct{}), make(chan struct{})
	defer close(let)
	c.clip.set(func() { c.clip.slow = func() { close(began); <-let } })
	go c.worker.readCopied(4)
	<-began
	c.svc.copies.mu.Lock()
	h := c.svc.copies.reads
	c.svc.copies.mu.Unlock()
	c.svc.End(false)
	select {
	case <-h.dead:
	case <-time.After(3 * time.Second):
		t.Fatal("the process that reads still runs")
	}
	eventually(t, "nothing reads", func() bool { c.svc.copies.mu.Lock(); defer c.svc.copies.mu.Unlock(); return !c.svc.copies.busy })
	if c.kept() {
		t.Fatal("something is kept")
	}
}

// A program that promised its content takes its time: an upload goes on meanwhile, and a second question is refused.
func TestASlowProgramHoldsNobodyUp(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	began, let := make(chan struct{}), make(chan struct{})
	c.clip.set(func() { c.clip.slow = func() { close(began); <-let } })
	first := make(chan Result, 1)
	go func() { r, _ := c.worker.readCopied(4); first <- r }()
	<-began
	c.clip.set(func() { c.clip.slow = nil })
	data := randBytes(3 << 20)
	if _, r := c.upload(data, upOpts{folder: "known:downloads", name: "a.bin"}); r != OK {
		t.Fatalf("an upload beside it: %s", r)
	}
	if r, _ := c.list(50, "known:downloads", c.inputKey); r != OK {
		t.Fatalf("a list beside it: %s", r)
	}
	if r, _ := c.worker.readCopied(4); r != Busy {
		t.Fatalf("a second reading: %s", r)
	}
	close(let)
	if r := <-first; r != OK {
		t.Fatalf("the first: %s", r)
	}
}

func TestAProgramThatNeverDelivers(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	let := make(chan struct{})
	defer close(let)
	c.clip.set(func() { c.clip.slow = func() { <-let } })
	began := time.Now()
	r, _ := c.worker.readCopied(4)
	if took := time.Since(began); r != HelperFailed || took < CopyReadWait-time.Second || took > CopyReadWait+2*time.Second {
		t.Fatalf("%s after %s", r, took)
	}
	c.clip.set(func() { c.clip.slow = nil })
	c.must(4, CopyText)
}

func TestTheClipboardIsNotReadWithoutEnd(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	c.must(4, CopyText)
	c.must(4, CopyText)
	c.seq++
	if r, _ := c.list(c.seq, `known:copied\4`, c.inputKey); r != ListCapped || c.clip.opens.Load() != 2 {
		t.Fatalf("the third at once: %s, %d readings", r, c.clip.opens.Load())
	}
}

// What a hostile process of the user says instead: a word, never more than is asked for, and never kept.
func TestAReaderThatLies(t *testing.T) {
	head := func(kind byte, more int) []byte {
		return append(append([]byte{0, 0, 0, 9, kind, 0, 0, 0, 1}, make([]byte, more)...), []byte{}...)
	}
	for what, body := range map[string][]byte{"nothing": {}, "too short": {0, 0, 0, 9, CopyText}, "no kind": head(0, 0), "a kind there is not": head(copyKinds+1, 0),
		"a text without its size": head(CopyText, 0), "a picture with more behind it": head(CopyPicture, copiedMeta+1), "more than a list holds": head(CopyFiles, ListBudget-copiedHead)} {
		t.Run(what, func(t *testing.T) {
			c := newCopyRig(t, mayCopy)
			c.helperFn = func(r io.Reader, w io.Writer) {
				for {
					_, p, err := readPipe(r, 1<<20)
					if err != nil {
						return
					}
					writePipe(w, TAnswer, append(append(bytes.Clone(p[:4]), byte(OK)), body...))
				}
			}
			if s := c.ask(4); s.r != HelperFailed || c.kept() {
				t.Fatalf("%s, kept: %v", s.r, c.kept())
			}
		})
	}
}

// ---- files ----

type copiedList2 struct {
	Dirs []string     `json:"dirs"`
	E    []CopiedFile `json:"e"`
	More int          `json:"more"`
}

func (c *copyRig) files(paths []string, all int) copiedList2 {
	c.t.Helper()
	c.clip.set(func() { c.clip.has = Copied{Clip: 9, Kind: CopyFiles, Paths: paths, All: all} })
	s := c.must(4, CopyFiles)
	var l copiedList2
	if err := json.Unmarshal(s.content, &l); err != nil {
		c.t.Fatal(err)
	}
	if s.n != 0 || c.kept() {
		c.t.Fatal("files have no copy to fetch")
	}
	return l
}

func TestCopiedFilesAreNamed(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	dir := `C:\Users\anna\Documents`
	c.fs.Put(dir+`\Τιμολόγιο.pdf`, make([]byte, 1234))
	c.fs.Mkdir(dir + `\Invoices`)
	c.fs.Put(dir+`\cloud.docx`, make([]byte, 5))
	c.fs.Recall = map[string]bool{strings.ToLower(dir + `\cloud.docx`): true}
	c.fs.Put(dir+`\link.txt`, nil)
	c.fs.Tags = map[string]uint32{strings.ToLower(dir + `\link.txt`): 0xA000000C}
	l := c.files([]string{dir + `\Τιμολόγιο.pdf`, dir + `\Invoices`, dir + `\cloud.docx`, dir + `\link.txt`, dir + `\gone.txt`, `\\server\share\plan.docx`, `Z:\share\x.txt`, `C:\`,
		`\\?\C:\Users\anna\Documents\Τιμολόγιο.pdf`}, 9)
	if len(l.E) != 9 || l.More != 0 {
		t.Fatalf("%d named, %d more", len(l.E), l.More)
	}
	at := func(i int) CopiedFile { return l.E[i] }
	if f := at(0); f.Name != "Τιμολόγιο.pdf" || f.Size != 1234 || f.Dir || f.Why != "" || l.Dirs[f.Folder] != dir {
		t.Errorf("a file: %+v in %q", f, l.Dirs[f.Folder])
	}
	if f := at(1); !f.Dir || f.Why != "" {
		t.Errorf("a folder: %+v", f)
	}
	if f := at(2); !f.Cloud {
		t.Errorf("a file in the cloud: %+v", f)
	}
	if f := at(3); !f.Link {
		t.Errorf("a link: %+v", f)
	}
	if f := at(4); f.Why != "not_found" {
		t.Errorf("a file that is gone: %+v", f)
	}
	if f := at(5); f.Why != "network_path" || l.Dirs[f.Folder] != `\\server\share` {
		t.Errorf("on another computer: %+v", f)
	}
	if f := at(6); f.Why != "network_path" {
		t.Errorf("on a mapped drive: %+v", f)
	}
	if f := at(7); !f.Dir || f.Name != "" || l.Dirs[f.Folder] != `C:\` {
		t.Errorf("a whole drive: %+v", f)
	}
	if f := at(8); f.Size != 1234 || l.Dirs[f.Folder] != dir {
		t.Errorf("a long path: %+v", f)
	}
	opened := c.fs.OpenDirs
	if c.files([]string{`\\server\share\plan.docx`, `\\?\UNC\server\share\plan.docx`, `//server/share/plan.docx`}, 3); c.fs.OpenDirs != opened {
		t.Error("a folder of another computer was opened: this PC would sign in there")
	}
	// the file itself is a download like any other
	if _, r, b := c.download(dir, "Τιμολόγιο.pdf", 1234); r != OK || len(b) != 1234 {
		t.Fatalf("the file: %s", r)
	}
}

func TestVeryManyFilesFitInTheAnswer(t *testing.T) {
	c := newCopyRig(t, mayCopy)
	dir := `C:\Users\anna\Documents`
	paths := make([]string, MaxEntries)
	for i := range paths {
		n := fmt.Sprintf(`%s\%04d.txt`, dir, i)
		c.fs.Put(n, []byte("x"))
		paths[i] = n
	}
	if l := c.files(paths, 5000); len(l.E) != MaxEntries || l.More != 5000-MaxEntries {
		t.Fatalf("%d named, %d more", len(l.E), l.More)
	}
	for i := range paths { // long names in as many folders: they do not fit
		paths[i] = fmt.Sprintf(`C:\%s\%04d\%s.txt`, strings.Repeat("d", 100), i, strings.Repeat("Ω", 200))
	}
	l := c.files(paths, 5000)
	if len(l.E) == 0 || len(l.E) == MaxEntries || len(l.E)+l.More != 5000 {
		t.Fatalf("%d named, %d more", len(l.E), l.More)
	}
}

func TestSplitPath(t *testing.T) {
	for p, want := range map[string][2]string{`C:\a`: {`C:\`, "a"}, `C:\a\b.txt`: {`C:\a`, "b.txt"}, `\\s\d\f`: {`\\s\d`, "f"}, `\\?\D:\x\y`: {`D:\x`, "y"}, `\\?\UNC\s\d\f`: {`\\?\UNC\s\d`, "f"}, "a": {"", "a"}} {
		if f, n := splitPath(p); f != want[0] || n != want[1] {
			t.Errorf("%q: %q %q", p, f, n)
		}
	}
}

func TestALogSaysNoSize(t *testing.T) {
	for n, want := range map[uint64]string{0: "under 100 KB", 99_999: "under 100 KB", 100_000: "100 KB to 1 MB", 1_000_000: "1 to 10 MB", 10_000_000: "over 10 MB"} {
		if got := sizeRange(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}
