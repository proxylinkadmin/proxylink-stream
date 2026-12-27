// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// procFS: what ONE helper process sees of the disk. When the process ends, Windows closes
// what it had open, whatever its code was doing: end does that.
type procFS struct {
	*MemFS
	noMark bool                               // the delete mark does nothing
	fail   error                              // what a write of data says
	step   func(name string, p *procFS) error // before each step at the part
	mu     sync.Mutex
	open   []PartFile
	ended  bool
	pipes  func()
}

type procDir struct {
	*memDir
	p *procFS
}

type procPart struct {
	PartFile
	p *procFS
}

func (p *procFS) OpenDir(at string) (Dir, error) {
	d, err := p.MemFS.OpenDir(at)
	if err != nil {
		return nil, err
	}
	return &procDir{d.(*memDir), p}, nil
}

func (d *procDir) CreateNew(name string) (PartFile, error) {
	f, err := d.memDir.CreateNew(name)
	if err != nil {
		return nil, err
	}
	d.p.mu.Lock()
	defer d.p.mu.Unlock()
	d.p.open = append(d.p.open, f)
	return &procPart{f, d.p}, nil
}

func (p *procFS) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pipes != nil {
		p.pipes()
	}
	p.ended = true
	for _, f := range p.open {
		f.Close()
	}
}

var errKilled = errors.New("this process has ended")

func (p *procFS) at(name string) error {
	p.mu.Lock()
	step := p.step
	p.mu.Unlock()
	if step != nil {
		if err := step(name, p); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		return errKilled
	}
	return nil
}

func (f *procPart) WriteStream(s string, b []byte) error {
	if err := f.p.at("internet mark"); err != nil {
		return err
	}
	return f.PartFile.WriteStream(s, b)
}

func (f *procPart) MarkDelete() error {
	if err := f.p.at("delete mark"); err != nil || f.p.noMark {
		return err
	}
	return f.PartFile.MarkDelete()
}

func (f *procPart) WriteAt(b []byte, off int64) (int, error) {
	if err := f.p.at("data"); err != nil {
		return 0, err
	}
	if f.p.fail != nil {
		return 0, f.p.fail
	}
	return f.PartFile.WriteAt(b, off)
}

func (f *procPart) ReadAt(b []byte, off int64) (int, error) {
	if err := f.p.at("hash"); err != nil {
		return 0, err
	}
	return f.PartFile.ReadAt(b, off)
}

func (f *procPart) ClearDelete() error {
	if err := f.p.at("clear"); err != nil {
		return err
	}
	return f.PartFile.ClearDelete()
}

func (f *procPart) HasStream(s string) bool { return f.p.at("look") == nil && f.PartFile.HasStream(s) }

func (f *procPart) Rename(to string, replace bool) error {
	if err := f.p.at("rename"); err != nil {
		return err
	}
	return f.PartFile.Rename(to, replace)
}

func (f *procPart) ClearHidden() error {
	if err := f.p.at("shown"); err != nil {
		return err
	}
	return f.PartFile.ClearHidden()
}

func (f *procPart) Delete() error {
	if f.p.at("delete") != nil {
		return errKilled
	}
	return f.PartFile.Delete()
}

// host: a Service on its own, each helper a procFS.
type host struct {
	*rig
	svc    *Service
	mu     sync.Mutex
	v      SessionView
	there  bool // a session is registered
	who    string
	procs  []*procFS
	ids    uint64
	noMark bool
	starts func(n int) (r io.ReadCloser, w io.WriteCloser, end func(), err error, mine bool) // nil: a helper that works
	step   func(string, *procFS) error
}

const annas = MemSID

func newHost(t *testing.T) *host {
	h := &host{rig: newRig(t), there: true, who: annas}
	h.v, _ = h.rig.view()
	h.svc = &Service{GrantPub: h.gpub, Device: device, HelperWait: 300 * time.Millisecond, SlowWait: 2 * time.Second, EndWait: 800 * time.Millisecond,
		Person: annas, User: func() (string, error) { h.mu.Lock(); defer h.mu.Unlock(); return h.who, nil },
		View:        func() (SessionView, bool) { h.mu.Lock(); defer h.mu.Unlock(); return h.v, h.there },
		StartHelper: h.startProc, StartActor: h.startActor}
	t.Cleanup(h.killAll)
	return h
}

func (h *host) startProc() (io.ReadCloser, io.WriteCloser, func(), error) {
	h.mu.Lock()
	p := &procFS{MemFS: h.fs, noMark: h.noMark, step: h.step}
	h.procs = append(h.procs, p)
	n, starts := len(h.procs), h.starts
	h.mu.Unlock()
	if starts != nil {
		if r, w, end, err, mine := starts(n); mine {
			return r, w, end, err
		}
	}
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	p.mu.Lock()
	p.pipes = func() { toR.Close(); fromW.Close() }
	p.mu.Unlock()
	go func() { ServeHelper(toR, fromW, p); fromW.Close() }()
	return fromR, toW, p.end, nil
}

func (h *host) killAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.procs {
		p.end()
	}
}

func (h *host) started() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.procs) }

func (h *host) set(f func()) { h.mu.Lock(); defer h.mu.Unlock(); f() }

func (h *host) window(n byte) { h.set(func() { h.v.Session = [16]byte{n}; h.there = true }) }

func (h *host) open(name string, size int, replace bool) (uint64, Result) {
	h.ids++
	h.mu.Lock()
	v := h.v
	h.mu.Unlock()
	r, _ := h.svc.Handle(TTransfer, Transfer{Device: device, Link: v.Link, Session: v.Session, ID: h.ids, Dir: Up, Folder: KnownDownloads,
		Name: name, Size: uint64(size), Cap: MaxCap, Replace: replace}.Sign(h.gpriv))
	return h.ids, r
}

func (h *host) write(id uint64, off int, b []byte) Result {
	r, _ := h.svc.Handle(TWrite, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), uint64(off)), b...))
	return r
}

func (h *host) commit(id uint64, b []byte) Result {
	h.mu.Lock()
	v := h.v
	h.mu.Unlock()
	r, _ := h.svc.Handle(TCommit, Commit{Session: v.Session, ID: id, Size: uint64(len(b)), SHA256: sha256.Sum256(b)}.Sign(h.gpriv))
	return r
}

func (h *host) whole(name string, b []byte) Result {
	id, r := h.open(name, len(b), false)
	if r == OK {
		r = h.write(id, 0, b)
	}
	if r == OK {
		r = h.commit(id, b)
	}
	return r
}

var (
	first  = []byte("a file of the same folder's copy that arrived")
	old    = []byte("the file that is to be replaced")
	middle = bytes.Repeat([]byte("new "), 4096)
)

// begun: one file arrived, and an upload over another is in the middle.
func (h *host) begun(t *testing.T) uint64 {
	t.Helper()
	h.fs.Put(dl+`\a.bin`, old)
	if r := h.whole("first.bin", first); r != OK {
		t.Fatalf("the first file: %v", r)
	}
	id, r := h.open("a.bin", 2*len(middle), true)
	if r != OK {
		t.Fatalf("open: %v", r)
	}
	if r := h.write(id, 0, middle); r != OK {
		t.Fatalf("write: %v", r)
	}
	if _, ok := h.fs.Get(dl + `\a.bin` + PartSuffix); !ok {
		t.Fatal("there is no part in the middle of the upload")
	}
	return id
}

func (h *host) clean(t *testing.T, what string) {
	t.Helper()
	for i := 0; i < 40 && strings.Contains(strings.Join(h.fs.Paths(), "|"), PartSuffix); i++ {
		time.Sleep(10 * time.Millisecond) // a killed one closes a moment later
	}
	noParts(t, h.fs, what)
	if b, _ := h.fs.Get(dl + `\first.bin`); !bytes.Equal(b, first) {
		t.Errorf("%s: the file that had arrived is not as it was", what)
	}
	if b, _ := h.fs.Get(dl + `\a.bin`); !bytes.Equal(b, old) {
		t.Errorf("%s: the file that was to be replaced is not as it was", what)
	}
}

func (h *host) ends(t *testing.T) {
	t.Helper()
	began := time.Now()
	h.svc.End(false)
	if d := time.Since(began); d > h.svc.EndWait+200*time.Millisecond {
		t.Errorf("the end took %v", d)
	}
}

// (2.6): the ways an upload can stop in the middle. Each with both mechanisms, with the
// delete mark alone (no helper can be started for the cleaning) and with the service's
// memory alone (the mark does nothing), where that one can do it.
func TestEveryEndDeletes(t *testing.T) {
	type mech struct {
		name             string
		mark, moreHelper bool
	}
	mechs := []mech{{"both", true, true}, {"the mark alone", true, false}, {"the memory alone", false, true}}
	for _, c := range []struct {
		name     string
		markOnly bool // nobody is left who could delete it, or nobody who may
		do       func(t *testing.T, h *host, id uint64)
	}{
		{"1 a request is in flight and the end gives up the helper", false, func(t *testing.T, h *host, id uint64) {
			hang := make(chan struct{})
			defer close(hang)
			h.procs[0].stepNow(func(name string, _ *procFS) error {
				if name == "data" {
					<-hang
				}
				return nil
			})
			h.svc.HelperWait = 5 * time.Second
			said := make(chan Result, 1)
			go func() { said <- h.write(id, len(middle), middle) }()
			time.Sleep(50 * time.Millisecond)
			h.ends(t)
			if r := <-said; r == OK {
				t.Error("the write that was cut said ok")
			}
		}},
		{"2 a write failed", false, func(t *testing.T, h *host, id uint64) {
			h.procs[0].fail = ErrDenied
			if r := h.write(id, len(middle), middle); r != Denied {
				t.Errorf("the write: %v", r)
			}
			h.clean(t, "before any end")
			h.ends(t)
		}},
		{"3 the helper ended earlier", false, func(t *testing.T, h *host, id uint64) {
			h.procs[0].end()
			if r := h.write(id, len(middle), middle); r == OK {
				t.Error("a write to nobody said ok")
			}
			h.ends(t)
		}},
		{"4 another person is signed in, their helper ended with them", true, func(t *testing.T, h *host, id uint64) {
			h.set(func() { h.who = bobSID })
			h.procs[0].end()
			h.ends(t)
			if h.started() != 1 {
				t.Error("a helper was started for another person")
			}
		}},
		{"4 another person is signed in, the helper is there", false, func(t *testing.T, h *host, id uint64) {
			h.set(func() { h.who = bobSID })
			if r, _ := h.svc.Handle(TList, []byte(KnownDownloads)); r != SessionEnded {
				t.Errorf("a listing for another person: %v", r)
			}
			h.clean(t, "before any end")
			if r := h.write(id, len(middle), middle); r != NotActive {
				t.Errorf("a write: %v", r)
			}
			h.ends(t)
		}},
		{"5 the worker's pipe closed", false, func(t *testing.T, h *host, id uint64) {
			r, w := io.Pipe()
			done := make(chan struct{})
			go func() { h.svc.Serve(r, io.Discard); close(done) }()
			w.Close()
			<-done
		}},
		{"6 a new window, and nobody said that the old one ended", false, func(t *testing.T, h *host, id uint64) {
			h.window(9)
			if r, b := h.svc.Handle(TList, []byte(KnownDownloads)); r != OK || bytes.Contains(b, []byte(PartSuffix)) {
				t.Errorf("the new window's first list: %v %s", r, b)
			}
			if r := h.write(id, len(middle), middle); r != NotActive {
				t.Errorf("a write of the old one: %v", r)
			}
		}},
		{"7 the service is gone and its job closes", true, func(t *testing.T, h *host, id uint64) { h.killAll() }},
	} {
		for _, m := range mechs {
			if c.markOnly && !m.mark {
				continue
			}
			t.Run(c.name+"/"+m.name, func(t *testing.T) {
				h := newHost(t)
				h.noMark = !m.mark
				h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
					return nil, nil, nil, errors.New("no more"), n > 1 && !m.moreHelper && !strings.HasPrefix(c.name, "6")
				}
				id := h.begun(t)
				c.do(t, h, id)
				h.clean(t, c.name)
				if h.started() > 3 {
					t.Errorf("%d helpers", h.started())
				}
			})
		}
	}
}

func (p *procFS) stepNow(f func(string, *procFS) error) { p.mu.Lock(); p.step = f; p.mu.Unlock() }

// The helper is ended before each of its steps with the part: with the mark alone nothing is
// left except between the clearing and the rename, and after the service's end nothing at all.
func TestEndedAtEachStep(t *testing.T) {
	data := []byte("the whole file")
	for _, s := range []string{"internet mark", "delete mark", "data", "hash", "clear", "look", "rename", "shown"} {
		h := newHost(t)
		h.step = func(name string, p *procFS) error {
			if name == s && p == h.procs[0] {
				p.end()
				return errKilled
			}
			return nil
		}
		r := h.whole("x.bin", data)
		left := strings.Contains(strings.Join(h.fs.Paths(), "|"), PartSuffix)
		gap := s == "internet mark" || s == "delete mark" || s == "look" || s == "rename"
		if left != gap {
			t.Errorf("ended before %s: a part is there: %v (%v)", s, left, r)
		}
		h.ends(t)
		noParts(t, h.fs, "ended before "+s)
		b, there := h.fs.Get(dl + `\x.bin`)
		if there != (s == "shown") || there && !bytes.Equal(b, data) {
			t.Errorf("ended before %s: the file is there: %v", s, there)
		}
	}
}

// silent: a helper that takes everything and says nothing.
func silent() (io.ReadCloser, io.WriteCloser, func()) {
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	go io.Copy(io.Discard, toR)
	return fromR, toW, func() { toR.Close(); fromW.Close() }
}

// The end keeps its one limit, whatever the helpers do, and what it could not confirm is
// deleted before the next window's first upload.
func TestTheEndKeepsItsLimit(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	for what, second := range map[string]func() (io.ReadCloser, io.WriteCloser, func(), error){
		"the second helper says nothing":     func() (io.ReadCloser, io.WriteCloser, func(), error) { r, w, e := silent(); return r, w, e, nil },
		"the second helper is never started": func() (io.ReadCloser, io.WriteCloser, func(), error) { <-stuck; return nil, nil, nil, errKilled },
		"no second helper":                   func() (io.ReadCloser, io.WriteCloser, func(), error) { return nil, nil, nil, errKilled },
	} {
		t.Run(what, func(t *testing.T) {
			h := newHost(t)
			h.noMark = true
			h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
				if n != 2 {
					return nil, nil, nil, nil, false
				}
				r, w, e, err := second()
				return r, w, e, err, true
			}
			var said []string
			h.svc.Logf = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
			h.begun(t)
			h.procs[0].stepNow(func(name string, _ *procFS) error { <-stuck; return nil }) // it never answers again
			h.ends(t)
			if _, ok := h.fs.Get(dl + `\a.bin` + PartSuffix); !ok {
				t.Fatal("this case is about a part that could not be deleted")
			}
			for _, l := range said {
				if strings.Contains(l, "a.bin") || strings.Contains(l, "known:") || strings.Contains(l, annas) {
					t.Errorf("a name in the log: %s", l)
				}
			}
			if !strings.Contains(strings.Join(said, "\n"), "1 unfinished file(s) not confirmed deleted") {
				t.Errorf("the log says nothing of it: %q", said)
			}
			h.window(9)
			if r := h.whole("next.bin", first); r != OK {
				t.Errorf("the next window's upload: %v", r)
			}
			h.clean(t, "after it")
			if len(h.svc.leftovers()) != 0 {
				t.Error("still remembered")
			}
		})
	}
}

// A helper that takes for ever to start holds up no end, and is ended when it comes.
func TestAStartThatHangsIsGivenUp(t *testing.T) {
	h := newHost(t)
	hang, came := make(chan struct{}), make(chan struct{})
	h.starts = func(int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
		<-hang
		r, w, e := silent()
		return r, w, func() { e(); close(came) }, nil, true
	}
	said := make(chan Result, 1)
	go func() { _, r := h.open("a.bin", 4, false); said <- r }()
	time.Sleep(50 * time.Millisecond)
	h.ends(t)
	select {
	case r := <-said:
		if r == OK {
			t.Error("the upload said ok")
		}
	case <-time.After(time.Second):
		t.Fatal("the upload still waits")
	}
	close(hang)
	select {
	case <-came:
	case <-time.After(time.Second):
		t.Error("the helper that came too late still runs")
	}
}

// Another program holds the part, or the first helper is slow to die: asked again within the
// limit. And a second End (the pipe closes after the session's end) does nothing more.
func TestTheEndAsksAgain(t *testing.T) {
	h := newHost(t)
	h.begun(t)
	time.AfterFunc(300*time.Millisecond, func() { h.fs.Mark(dl+`\a.bin`+PartSuffix, false) })
	h.svc.help.end() // it is gone, and the part it had is, for the test, somebody else's
	h.fs.Put(dl+`\a.bin`+PartSuffix, middle)
	h.fs.Mark(dl+`\a.bin`+PartSuffix, true)
	h.ends(t)
	h.clean(t, "it was let go after 300 ms")
	n := h.started()
	h.svc.End(true)
	if h.started() != n {
		t.Error("a second end started a helper")
	}
}

// Mark: another handle holds the file with the delete mark, or lets it go (tests).
func (m *MemFS) Mark(p string, on bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.files[strings.ToLower(p)]; f != nil {
		f.marked = on
	}
}

// After an end nothing is asked or started for the old window, whatever still comes.
func TestNothingAfterTheEnd(t *testing.T) {
	h := newHost(t)
	id := h.begun(t)
	h.set(func() { h.there = false }) // svcpipe takes the session away first
	h.ends(t)
	n := h.started()
	if r := h.write(id, len(middle), middle); r != SessionEnded {
		t.Errorf("a write: %v", r)
	}
	if _, r := h.open("b.bin", 4, false); r != SessionEnded {
		t.Errorf("an upload: %v", r)
	}
	if r, _ := h.svc.Handle(TAbort, append(binary.BigEndian.AppendUint64(nil, id), AbortKeep)); r != NotActive {
		t.Errorf("an abort: %v", r)
	}
	if r, _ := h.svc.helperDo(HList, appendStr(nil, KnownDownloads), ListBudget); r != SessionEnded {
		t.Errorf("a request that was on its way: %v", r)
	}
	if h.started() != n {
		t.Error("a helper was started")
	}
	h.clean(t, "after it")
}

// A drop of the worker's (AbortKeep) keeps nothing, a pause inside a copy is no end, and a
// failed upload stands in nobody's way.
func TestAnAbortKeepsNothing(t *testing.T) {
	for _, mode := range []byte{AbortDelete, AbortKeep} {
		h := newHost(t)
		id := h.begun(t)
		time.Sleep(50 * time.Millisecond) // a pause
		if r := h.write(id, len(middle), middle[:100]); r != OK {
			t.Fatalf("after a pause: %v", r)
		}
		if r, _ := h.svc.Handle(TAbort, append(binary.BigEndian.AppendUint64(nil, id), mode)); r != OK {
			t.Errorf("abort: %v", r)
		}
		h.clean(t, "an abort")
		if r := h.whole("next.bin", first); r != OK {
			t.Errorf("the next upload: %v", r)
		}
		if len(h.svc.leftovers()) != 0 {
			t.Error("still remembered")
		}
	}
	h := newHost(t)
	id := h.begun(t)
	h.procs[0].fail = ErrDenied
	h.write(id, len(middle), middle)
	h.procs[0].fail = nil
	if r := h.whole("next.bin", first); r != OK {
		t.Errorf("the upload after a failed write: %v", r)
	}
	// a part that was there before is nobody's of ours: it is said, and not deleted
	h.fs.Put(dl+`\theirs.bin`+PartSuffix, old)
	if _, r := h.open("theirs.bin", 4, false); r != PartExists {
		t.Errorf("a part of before: %v", r)
	}
	h.ends(t)
	if b, _ := h.fs.Get(dl + `\theirs.bin` + PartSuffix); !bytes.Equal(b, old) {
		t.Error("a part that was not ours was deleted")
	}
}

// The person comes from outside and stays: also after a new window, and nobody else is ever
// asked for a helper or an action.
func TestThePersonStays(t *testing.T) {
	h := newHost(t)
	h.fs.Put(draft, []byte("the draft"))
	list := func() Result { r, _ := h.svc.Handle(TList, []byte(KnownDownloads)); return r }
	del := func() Result {
		h.ids++
		tr := ask(h.fs, Delete, draft)
		tr.ID, tr.Link, tr.Session = h.ids, h.v.Link, h.v.Session
		r, _ := h.svc.Handle(TAct, sentAs(TAct, tr.Sign(h.gpriv)))
		return r
	}
	if r := list(); r != OK {
		t.Fatalf("the person: %v", r)
	}
	h.set(func() { h.who = bobSID })
	if _, r := h.open("b.bin", 4, false); r != SessionEnded || h.svc.help != nil {
		t.Errorf("an upload for another while the person's helper runs: %v", r)
	}
	for n := byte(1); n <= 2; n++ {
		h.window(n)
		h.set(func() { h.who = bobSID })
		procs := h.started()
		if r := list(); r != SessionEnded {
			t.Errorf("window %d, a list for another: %v", n, r)
		}
		if _, r := h.open("b.bin", 4, false); r != SessionEnded {
			t.Errorf("window %d, an upload for another: %v", n, r)
		}
		if r := del(); r != SessionEnded {
			t.Errorf("window %d, a delete for another: %v", n, r)
		}
		h.set(func() { h.who = "" })
		if r := list(); r != NoUser {
			t.Errorf("window %d, nobody: %v", n, r)
		}
		if h.started() != procs || h.actorUser.Load() != nil {
			t.Errorf("window %d: a process was started for another person", n)
		}
		h.set(func() { h.who = annas })
		if r := list(); r != OK {
			t.Errorf("window %d, the person is back: %v", n, r)
		}
	}
	if r := del(); r != OK || h.actorUser.Load() != annas {
		t.Errorf("a delete for the person: %v, for %v", r, h.actorUser.Load())
	}
	h2 := newHost(t)
	h2.svc.Person = ""
	if r, _ := h2.svc.Handle(TList, []byte(KnownDownloads)); r != HelperFailed || len(h2.procs) != 0 {
		t.Errorf("no person given: %v, %d helpers", r, len(h2.procs))
	}
}

// One try per signature also here: the first answer spends the id, whatever changes after it.
func TestTheIDIsSpentFirst(t *testing.T) {
	h := newHost(t)
	h.v.Live = false
	send := func() Result {
		r, _ := h.svc.Handle(TTransfer, Transfer{Device: device, Link: h.v.Link, Session: h.v.Session, ID: 5, Dir: Up, Folder: KnownDownloads,
			Name: "a.bin", Size: 4, Cap: MaxCap}.Sign(h.gpriv))
		return r
	}
	if r := send(); r != Expired {
		t.Errorf("the first delivery: %v", r)
	}
	h.set(func() { h.v.Live = true })
	if r := send(); r != Replayed {
		t.Errorf("the second: %v", r)
	}
	h.svc.End(false)
	if r := send(); r != Replayed {
		t.Errorf("after the end: %v", r)
	}
}

// Many files, ends and requests at once: no part is left, and the race detector looks on.
func TestEndsAndUploadsAtOnce(t *testing.T) {
	h := newHost(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := byte(1); ; n++ {
			select {
			case <-stop:
				return
			case <-time.After(7 * time.Millisecond):
			}
			if n%3 == 0 {
				h.window(n)
			}
			h.svc.End(n%2 == 0)
		}
	}()
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("f%d.bin", i)
		r := h.whole(name, middle)
		if b, ok := h.fs.Get(dl + `\` + name); r == OK && !bytes.Equal(b, middle) || ok && len(b) != len(middle) {
			t.Fatalf("%s: %v, there %v, %d bytes", name, r, ok, len(b))
		}
	}
	close(stop)
	wg.Wait()
	h.svc.End(false)
	for i := 0; i < 40 && strings.Contains(strings.Join(h.fs.Paths(), "|"), PartSuffix); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	noParts(t, h.fs, "after all of it")
}

// A part that one end could not confirm is looked for by the next one, also when no session
// is left: the service's last end is the last that can. And then there is nothing more to do.
func TestALaterEndLooksAgain(t *testing.T) {
	for what, begin := range map[string]func(h *host){
		"the memory alone": func(h *host) {
			h.noMark = true
			h.begun(t)
			h.procs[0].end()
		},
		"as it is built, ended between the clearing and the rename": func(h *host) {
			h.fs.Put(dl+`\a.bin`, old)
			h.whole("first.bin", first)
			h.procs[0].stepNow(func(name string, p *procFS) error {
				if name == "rename" {
					p.end()
					return errKilled
				}
				return nil
			})
			h.whole("x.bin", middle)
		},
	} {
		t.Run(what, func(t *testing.T) {
			h := newHost(t)
			var none atomic.Bool
			none.Store(true)
			h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
				return nil, nil, nil, errKilled, n > 1 && none.Load()
			}
			begin(h)
			h.set(func() { h.there = false })
			h.ends(t)
			if len(h.svc.leftovers()) != 1 {
				t.Fatal("this case is about a part that could not be confirmed")
			}
			none.Store(false)
			h.ends(t)
			h.clean(t, "after the later end")
			n := h.started()
			if h.svc.End(true); h.started() != n || len(h.svc.leftovers()) != 0 {
				t.Error("an end with nothing left started a helper, or something is still remembered")
			}
		})
	}
}

// The session ends while the process of a rename or a delete is still starting: nothing is
// handed to it, also when a new window is open by then.
func TestNoActionBeginsAfterTheEnd(t *testing.T) {
	for _, dir := range []byte{Rename, Delete} {
		for _, next := range []bool{false, true} {
			h := newHost(t)
			h.fs.Put(draft, []byte("the draft"))
			h.svc.Handle(TList, []byte(KnownDocuments))
			in, goOn, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
			h.svc.StartActor = func(u string) (io.ReadCloser, io.WriteCloser, func(), error) {
				close(in)
				<-goOn
				r, w, end, err := h.startActor(u)
				return r, w, func() { end(); close(ended) }, err
			}
			tr := ask(h.fs, dir, draft)
			if dir == Rename {
				tr = renamed(tr, "new.docx")
			}
			tr.ID, tr.Link, tr.Session = 900, h.v.Link, h.v.Session
			said := make(chan Result, 1)
			go func() { r, _ := h.svc.Handle(TAct, sentAs(TAct, tr.Sign(h.gpriv))); said <- r }()
			<-in
			h.set(func() { h.there = false })
			h.ends(t)
			if next {
				h.window(9)
				if r, _ := h.svc.Handle(TList, []byte(KnownDocuments)); r != OK {
					t.Fatalf("the new window: %v", r)
				}
			}
			close(goOn)
			if r := <-said; r != SessionEnded {
				t.Errorf("%d, a new window %v: %v", dir, next, r)
			}
			<-ended
			if _, ok := h.fs.Get(draft); !ok {
				t.Errorf("%d, a new window %v: it was done after the end", dir, next)
			}
		}
	}
}

// A make-folder that waited for the helper through the end is not made in the next window.
func TestNoFolderOfTheLastWindow(t *testing.T) {
	h := newHost(t)
	h.svc.Handle(TList, []byte(KnownDownloads))
	h.svc.lockHelper(0)
	tr := Transfer{Device: device, Link: h.v.Link, Session: h.v.Session, ID: 900, Dir: MakeFolder, Folder: KnownDownloads, Name: "New"}
	said := make(chan Result, 1)
	go func() { r, _ := h.svc.Handle(TMkdir, sentAs(TMkdir, tr.Sign(h.gpriv))); said <- r }()
	time.Sleep(50 * time.Millisecond)
	h.ends(t)
	h.window(9)
	h.svc.current()
	h.svc.unlockHelper()
	if r := <-said; r != SessionEnded || h.fs.Has(dl+`\New`) {
		t.Errorf("%v, made: %v", r, h.fs.Has(dl+`\New`))
	}
}

// Whose files they are and who is there: without the one or the other nobody gets files.
func TestNobodyNamedNoFiles(t *testing.T) {
	testsNameNobody.Store(false)
	defer testsNameNobody.Store(true)
	who := func() (string, error) { return annas, nil }
	for what, c := range map[string]struct {
		person string
		user   func() (string, error)
	}{"neither": {"", nil}, "no Person": {"", who}, "no User": {annas, nil}} {
		h := newHost(t)
		h.fs.Put(draft, []byte("the draft"))
		h.svc.Person, h.svc.User = c.person, c.user
		if r, _ := h.svc.Handle(TList, []byte(KnownDownloads)); r != HelperFailed {
			t.Errorf("%s: a list: %v", what, r)
		}
		if _, r := h.open("a.bin", 4, false); r != HelperFailed {
			t.Errorf("%s: an upload: %v", what, r)
		}
		tr := ask(h.fs, Delete, draft)
		tr.ID, tr.Link, tr.Session = 900, h.v.Link, h.v.Session
		if r, _ := h.svc.Handle(TAct, sentAs(TAct, tr.Sign(h.gpriv))); r != HelperFailed {
			t.Errorf("%s: a delete: %v", what, r)
		}
		if h.started() != 0 || h.actorUser.Load() != nil {
			t.Errorf("%s: a process was started", what)
		}
	}
}

// The person is compared for each block and before a file gets its name.
func TestEachBlockIsForThePerson(t *testing.T) {
	for who, want := range map[string]Result{bobSID: SessionEnded, "": NoUser} {
		for _, what := range []string{"read", "write", "commit"} {
			h := newHost(t)
			h.fs.Put(dl+`\d.bin`, make([]byte, 100))
			h.ids++
			down := Transfer{Device: device, Link: h.v.Link, Session: h.v.Session, ID: h.ids, Dir: Down, Folder: KnownDownloads, Name: "d.bin", Size: 100, Cap: MaxCap}
			if r, _ := h.svc.Handle(TTransfer, down.Sign(h.gpriv)); r != OK {
				t.Fatal(r)
			}
			read := func(off byte) (Result, []byte) {
				req := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, down.ID), uint64(off))
				return h.svc.Handle(TRead, binary.BigEndian.AppendUint32(req, 50))
			}
			up, r := h.open("u.bin", len(middle), false)
			if r != OK {
				t.Fatal(r)
			}
			if r, _ := read(0); r != OK {
				t.Fatalf("the person's own read: %v", r)
			}
			if what == "commit" {
				if r := h.write(up, 0, middle); r != OK {
					t.Fatal(r)
				}
			}
			h.set(func() { h.who = who })
			var b []byte
			switch what {
			case "read":
				r, b = read(50)
			case "write":
				r = h.write(up, 0, middle)
			case "commit":
				r = h.commit(up, middle)
			}
			if r != want || len(b) != 0 {
				t.Errorf("%s with %q at the console: %v, %d bytes", what, who, r, len(b))
			}
			if _, ok := h.fs.Get(dl + `\u.bin`); ok {
				t.Errorf("%s with %q at the console: the file has its name", what, who)
			}
			if what != "read" || who == bobSID {
				noParts(t, h.fs, what)
			}
			h.set(func() { h.who = annas })
			switch what {
			case "read":
				r, _ = read(50)
			case "write":
				r = h.write(up, 0, middle)
			case "commit":
				r = h.commit(up, middle)
			}
			if r != NotActive {
				t.Errorf("%s, the person is back: %v", what, r)
			}
			h.ends(t)
			noParts(t, h.fs, "after the end")
		}
	}
}

// A part that was there before the upload is not deleted when the helper dies over it, and
// one that was not there is.
func TestAnOlderPartIsNotOurs(t *testing.T) {
	for _, c := range []struct {
		what   string
		says   Result // of the older part; the helper dies over the next request
		dies   bool   // already over the question
		remain bool
	}{{"asked for the part", OK, true, true}, {"asked for the upload", OK, false, true}, {"there was none", NotFound, false, false}} {
		h := newHost(t)
		h.fs.Put(dl+`\x.bin`+PartSuffix, old)
		h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
			if n > 1 {
				return nil, nil, nil, nil, false
			}
			toR, toW := io.Pipe()
			fromR, fromW := io.Pipe()
			end := func() { toR.Close(); fromW.Close() }
			go func() {
				defer end()
				typ, p, err := readPipe(toR, MaxPipe)
				if err != nil || typ != hHasPart || c.dies {
					return
				}
				writePipe(fromW, TAnswer, append(p[:4:4], byte(c.says)))
				readPipe(toR, MaxPipe)
			}()
			return fromR, toW, end, nil, true
		}
		if _, r := h.open("x.bin", 10, false); r != HelperFailed {
			t.Errorf("%s: %v", c.what, r)
		}
		h.ends(t)
		if _, ok := h.fs.Get(dl + `\x.bin` + PartSuffix); ok != c.remain {
			t.Errorf("%s: the part is there: %v", c.what, ok)
		}
	}
}

// The older part went after the question: then the part that was opened is ours after all.
func TestAPartOpenedWhereAnOlderOneWasIsOurs(t *testing.T) {
	h := newHost(t)
	h.fs.Put(dl+`\x.bin`+PartSuffix, old)
	h.svc.Handle(TList, []byte(KnownDownloads))
	look, opened, r := h.svc.opening(h.v, Transfer{Dir: Up, Folder: KnownDownloads, Name: "x.bin"})
	if r != OK || look() != OK || len(h.svc.leftovers()) != 0 {
		t.Fatalf("%v, remembered %d", r, len(h.svc.leftovers()))
	}
	if opened(PartExists); len(h.svc.leftovers()) != 0 {
		t.Error("one that was refused is remembered")
	}
	if opened(OK); len(h.svc.leftovers()) != 1 {
		t.Error("one that is open is not remembered")
	}
}

// In the place of the shared test's "flood": the first request of an upload is the question
// for an older part, so the flood is met by the open.
func TestAFloodingHelperIsEnded(t *testing.T) {
	h := newHost(t)
	h.starts = func(int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
		toR, toW := io.Pipe()
		fromR, fromW := io.Pipe()
		go func() {
			_, p, err := readPipe(toR, MaxPipe)
			for err == nil {
				err = writePipe(fromW, TAnswer, append(p[:4:4], byte(NotFound)))
			}
		}()
		return fromR, toW, func() { toR.Close(); fromW.Close() }, nil, true
	}
	if _, r := h.open("a.bin", 10, false); r != HelperFailed || h.svc.Counts.HelperKilled == 0 {
		t.Errorf("%v, %d ended", r, h.svc.Counts.HelperKilled)
	}
	if n := len(h.fs.Paths()); n != 0 {
		t.Errorf("%d files", n)
	}
}

// lateFS: Windows is still making the part when the helper is ended.
type lateFS struct {
	*MemFS
	in, goOn chan struct{}
	made     chan PartFile
}
type lateDir struct {
	*memDir
	f *lateFS
}

func (l *lateFS) OpenDir(p string) (Dir, error) {
	d, err := l.MemFS.OpenDir(p)
	if err != nil {
		return nil, err
	}
	return &lateDir{d.(*memDir), l}, nil
}

func (d *lateDir) CreateNew(n string) (PartFile, error) {
	close(d.f.in)
	<-d.f.goOn
	f, err := d.memDir.CreateNew(n)
	if err == nil {
		f.Close() // the dying process: its handles close, no code of ours runs, no delete mark yet
	}
	d.f.made <- f
	return nil, errKilled
}

func (h *host) startLate(l *lateFS, wrap func(io.ReadCloser) io.ReadCloser) {
	h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
		if n != 1 {
			return nil, nil, nil, nil, false
		}
		toR, toW := io.Pipe()
		fromR, fromW := io.Pipe()
		go ServeHelper(toR, fromW, l)
		return wrap(fromR), toW, func() { toR.Close(); fromW.Close() }, nil, true
	}
}

type goner struct {
	io.ReadCloser
	gone func() bool
}

func (g goner) Gone() bool { return g.gone() }

// The end comes while the part is being made, and it is made after the next helper found
// nothing. Nobody knows here when the first helper is really gone.
func TestAPartMadeAfterTheKill(t *testing.T) {
	h := newHost(t)
	l := &lateFS{MemFS: h.fs, in: make(chan struct{}), goOn: make(chan struct{}), made: make(chan PartFile, 1)}
	h.startLate(l, func(r io.ReadCloser) io.ReadCloser { return r })
	said := make(chan Result, 1)
	go func() { _, r := h.open("x.bin", 10, false); said <- r }()
	<-l.in
	h.set(func() { h.there = false })
	h.svc.End(true)
	if n := len(h.svc.leftovers()); n != 1 || <-said == OK {
		t.Errorf("remembered %d", n)
	}
	close(l.goOn)
	<-l.made
	h.svc.End(true)
	if _, ok := h.fs.Get(dl + `\x.bin` + PartSuffix); ok || len(h.svc.leftovers()) != 0 {
		t.Errorf("the part stays: %v, remembered %d", ok, len(h.svc.leftovers()))
	}
	h.window(9)
	if r := h.whole("x.bin", middle); r != OK {
		t.Errorf("the next window's upload of the same name: %v", r)
	}
}

// Where it is known, the same end waits for it, within its limit, and nothing is left.
func TestTheEndWaitsForTheDyingHelper(t *testing.T) {
	for _, made := range []bool{true, false} {
		h := newHost(t)
		h.svc.EndWait = 2 * time.Second
		l := &lateFS{MemFS: h.fs, in: make(chan struct{}), goOn: make(chan struct{}), made: make(chan PartFile, 1)}
		var gone atomic.Bool
		h.startLate(l, func(r io.ReadCloser) io.ReadCloser { return goner{r, gone.Load} })
		go h.open("x.bin", 10, false)
		<-l.in
		h.set(func() { h.there = false })
		go func() {
			time.Sleep(time.Second)
			if made {
				close(l.goOn)
				<-l.made
			}
			gone.Store(true)
		}()
		b := time.Now()
		h.svc.End(true)
		if d := time.Since(b); d < 900*time.Millisecond || d > 1900*time.Millisecond {
			t.Errorf("made %v: %v", made, d)
		}
		if _, ok := h.fs.Get(dl + `\x.bin` + PartSuffix); ok || len(h.svc.leftovers()) != 0 {
			t.Errorf("made %v: the part stays: %v, remembered %d", made, ok, len(h.svc.leftovers()))
		}
		if !made {
			close(l.goOn)
		}
	}
}

// The longest there is: ends in a row, each with a helper that never starts or never
// answers. The service's owner counts with EndsWait.
func TestEndsInARow(t *testing.T) {
	for _, starts := range []bool{true, false} {
		h := newHost(t)
		h.noMark = true
		h.svc.EndWait = 0 // as built
		stuck := make(chan struct{})
		defer close(stuck)
		h.starts = func(n int) (io.ReadCloser, io.WriteCloser, func(), error, bool) {
			if n == 1 {
				return nil, nil, nil, nil, false
			}
			if !starts {
				<-stuck
				return nil, nil, nil, errKilled, true
			}
			r, w, e := silent()
			return r, w, e, nil, true
		}
		h.begun(t)
		h.procs[0].stepNow(func(string, *procFS) error { <-stuck; return nil })
		h.set(func() { h.there = false })
		all := time.Now()
		for i := 1; i <= 3; i++ {
			b := time.Now()
			h.svc.End(i == 1)
			if d := time.Since(b); d > defaultEndWait+300*time.Millisecond {
				t.Errorf("end %d took %v", i, d)
			}
		}
		if d := time.Since(all); d > EndsWait+500*time.Millisecond {
			t.Errorf("all: %v", d)
		}
	}
}
