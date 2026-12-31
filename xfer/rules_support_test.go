// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"fmt"
	"io"
	"testing"
	"time"
)

const (
	bob      = `C:\Users\bob`
	bobsFile = bob + `\Documents\secret.txt`
	bobSID   = "S-1-5-21-1-2-3-1002"
)

// twoPeople: a disk whose file system lets this person into every folder, also bob's.
func twoPeople(t *testing.T) *MemFS {
	fs := newRig(t).fs
	fs.Mkdir(bob + `\Documents\Empty`)
	fs.Mkdir(`C:\Users\carol`) // on no list
	fs.Mkdir(`C:\Users\Public\Documents`)
	fs.Put(bobsFile, []byte("bob's"))
	fs.Put(`C:\Users\carol\old.txt`, []byte("carol's"))
	fs.Put(`C:\Users\Public\Documents\all.txt`, []byte("everybody's"))
	fs.Put(draft, []byte("the draft"))
	fs.People = map[string]string{MemSID: `C:\Users\anna`, bobSID: bob, "S-1-5-18": `C:\Windows\system32\config\systemprofile`}
	return fs
}

func sizeOf(fs *MemFS, p string) uint64 { b, _ := fs.Get(p); return uint64(len(b)) }

// Every verb on the folder (as a page would name it), whose real place is at. The words, in order.
type verbs struct{ list, down, up, mkdir, rename, del, clean Result }

func every(fs *MemFS, folder, at, file string) (v verbs) {
	h := &helperState{fs: fs}
	v.list, _ = h.listing(folder)
	v.down = h.openDown(folder, file, sizeOf(fs, at+`\`+file))
	h.closeDown()
	if v.up = h.openUp(folder, "new.txt", 4, 0, false); v.up == OK {
		h.closeUp(true)
	}
	v.mkdir = h.mkdir(folder, "New", "")
	v.clean, _ = h.do(HClean, appendStr(appendStr(nil, folder), "none.txt"))
	t := fs.Signed(Transfer{Device: device, Dir: Rename, Folder: folder, Name: file}, at+`\`+file)
	t.NewName = "renamed.txt"
	v.rename = act(fs, t)
	t.Dir, t.NewName = Delete, ""
	v.del = act(fs, t)
	return v
}

// What is refused whoever signed it, by the service (the same word on every delivery that
// comes before the id is looked up again) and by the helper or the action's process again.
func TestSignedAndRefusedAllTheSame(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	rg.fs.Put(dl+`\big.iso`+PartSuffix, make([]byte, 1000))
	svc := &Service{GrantPub: rg.gpub, Device: device, View: rg.view, HelperWait: time.Second, StartHelper: rg.startHelper}
	svc.StartActor = rg.startActor
	base := Transfer{Device: device, Link: rg.link, Session: rg.sid, Folder: KnownDownloads, Name: "big.iso"}
	resume := base
	resume.ID, resume.Dir, resume.Size, resume.Cap, resume.Offset, resume.ResumeOf = 1, Up, 2000, MaxCap, 500, 7
	gone := permanent(ask(rg.fs, Delete, draft))
	gone.ID, gone.Link, gone.Session = 2, rg.link, rg.sid
	for _, c := range []struct {
		what string
		typ  byte
		t    Transfer
		want Result
	}{{"a resume", TTransfer, resume, Fields}, {"a delete for good", TAct, gone, Fields}} {
		for i := 0; i < 2; i++ {
			if r, _ := svc.Handle(c.typ, sentAs(c.typ, c.t.Sign(rg.gpriv))); r != c.want {
				t.Errorf("%s, delivery %d: %v, want %v", c.what, i+1, r, c.want)
			}
		}
	}
	cl := Clean{Device: device, Session: rg.sid, Parts: []Part{{Folder: KnownDownloads, Name: "big.iso"}}}
	if r, out := svc.Handle(TClean, cl.Sign(rg.gpriv)); r != Fields || len(out) != 0 {
		t.Errorf("a clean list: %v %v", r, out)
	}
	if svc.Counts.HelperStarts != 0 || svc.Counts.Actions != 0 {
		t.Errorf("something was started: %+v", svc.Counts)
	}
	// without the service
	h := &helperState{fs: rg.fs}
	if r := h.openUp(KnownDownloads, "big.iso", 2000, 500, false); r != Fields {
		t.Errorf("the helper, a resume: %v", r)
	}
	if r := act(rg.fs, permanent(ask(rg.fs, Delete, draft))); r != Fields {
		t.Errorf("the action's process, a delete for good: %v", r)
	}
	if b, _ := rg.fs.Get(dl + `\big.iso` + PartSuffix); len(b) != 1000 || sizeOf(rg.fs, draft) == 0 {
		t.Error("something was touched")
	}
}

// sentAs: how the worker hands it over (gate.go, withHeld).
func sentAs(typ byte, wire []byte) []byte {
	if typ == TTransfer {
		return wire
	}
	return append(make([]byte, 4), wire...)
}

// Whatever token the helper was started with, it never serves files as a service account.
func TestNoFilesAsSystem(t *testing.T) {
	for sid := range serviceSIDs {
		fs := twoPeople(t)
		fs.People[sid], fs.Act.SID = `C:\Windows\system32\config\systemprofile`, sid
		h := &helperState{fs: fs}
		for typ, p := range map[byte][]byte{
			HList:     appendStr(nil, `C:\`),
			HOpenDown: append(appendStr(appendStr(nil, KnownDocuments), "draft.docx"), 0, 0, 0, 0, 0, 0, 0, 9),
			HMkdir:    appendStr(appendStr(appendStr(nil, KnownDownloads), "New"), ""),
			hHasPart:  appendStr(appendStr(nil, KnownDownloads), "a"),
		} {
			if r, _ := h.do(typ, p); r != HelperFailed {
				t.Errorf("%s, %c: %v", sid, typ, r)
			}
		}
		if r := act(fs, ask(fs, Delete, draft)); r != HelperFailed {
			t.Errorf("%s, a delete: %v", sid, r)
		}
	}
}

// Another person's folder is a folder like any other. What Windows says is all there is.
func TestAnotherPersonsFolderIsAPlace(t *testing.T) {
	fs := twoPeople(t)
	if got := every(fs, bob+`\Documents`, bob+`\Documents`, "secret.txt"); got != (verbs{OK, OK, OK, OK, OK, NotFound, NotFound}) {
		t.Errorf("%v", got) // the delete looks for the name before the rename
	}
	h := &helperState{fs: fs}
	for p, want := range map[string]Result{ // where a file runs as somebody who did not choose it stays shut
		bob + `\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`: StartupFolder,
		bob + `\Documents\WindowsPowerShell`:                                   UploadPlace,
	} {
		fs.Mkdir(p)
		if r := h.openUp(p, "a.txt", 1, 0, false); r != want {
			t.Errorf("%s: %v", p, r)
		}
	}
	all := whole(ask(fs, Delete, bob))
	all.Folder = `C:\Users`
	if r := act(fs, all); r != StartupFolder {
		t.Errorf("a whole profile: %v", r)
	}
}

// A shortcut and its like come from that PC too.
func TestEveryKindIsTaken(t *testing.T) {
	for _, n := range []string{"desktop.ini", "a.lnk", "a.url", "a.library-ms", "a.dll", "a.txt"} {
		fs := newRig(t).fs
		fs.Put(dl+`\`+n, []byte("x"))
		if r := (&helperState{fs: fs}).openDown(KnownDownloads, n, 1); r != OK {
			t.Errorf("the helper, %s: %v", n, r)
		}
		tr := Transfer{Device: device, Session: [16]byte{1}, Link: 1, ID: 1, Dir: Down, Folder: KnownDownloads, Name: n, Size: 1, Cap: MaxCap}
		if r := sameAnswer(tr, device, 1, [16]byte{1}); r != OK {
			t.Errorf("the service, %s: %v", n, r)
		}
	}
}

// fullMem: a disk seen with the full rights of an administrator; plain: the folders the person's plain rights may change.
type fullMem struct {
	*MemFS
	full  bool
	plain map[string]bool
	owner []bool          // OwnNew
	fixed map[string]bool // items that the plain rights may not take away
	steer map[string]bool // paths that the plain rights could change
}

func (f *fullMem) PlainSteers(p string) bool { return f.steer[p] }

func (f *fullMem) OwnNew(person bool) error { f.owner = append(f.owner, person); return nil }

func (f *fullMem) Full() bool { return f.full }
func (f *fullMem) PlainMay(d Dir, item string) bool {
	p, _ := d.FinalPath()
	return f.plain[p] && !(item != "" && f.fixed[item])
}

// With full rights nothing is changed through a link that a program without rights could have made.
func TestFullRightsAreNotSteered(t *testing.T) {
	const win = `C:\Windows\System32`
	no, yes := verbs{OK, OK, FolderIsALink, FolderIsALink, FolderIsALink, FolderIsALink, NotFound}, verbs{OK, OK, OK, OK, OK, NotFound, NotFound}
	for _, c := range []struct {
		what, folder, at string
		set              func(*MemFS)
		full             bool
		want             verbs
	}{
		{"the folder that was named", win, win, nil, true, yes},
		{"in other capitals", `c:\windows\SYSTEM32`, win, nil, true, yes},
		{"a link on the Desktop", KnownDesktop + `\pictures`, win, func(m *MemFS) { m.Aliases[`C:\Users\anna\Desktop\pictures`] = win }, true, no},
		{"the same link by its full path", `C:\Users\anna\Desktop\pictures`, win, func(m *MemFS) { m.Aliases[`C:\Users\anna\Desktop\pictures`] = win }, true, no},
		{"Desktop itself moved there by a setting of the person's", KnownDesktop, win, func(m *MemFS) { m.KnownF[KnownDesktop] = win }, true, no},
		{"a link in another person's folder", bob + `\j`, win, func(m *MemFS) { m.Aliases[bob+`\j`] = win }, true, no},
		{"Documents, which the plain rights may change", KnownDocuments, docs, nil, true, yes},
		{"plain rights: Windows says it all", KnownDesktop + `\pictures`, win, func(m *MemFS) { m.Aliases[`C:\Users\anna\Desktop\pictures`] = win }, false, yes},
	} {
		m := twoPeople(t)
		m.ReadOnly = nil // these rights open it
		m.Mkdir(win)
		m.Mkdir(`C:\Users\anna\Desktop`)
		m.Put(c.at+`\f.txt`, []byte("text"))
		if c.set != nil {
			c.set(m)
		}
		fs := &fullMem{MemFS: m, full: c.full, plain: map[string]bool{docs: true}}
		h := &helperState{fs: fs}
		var v verbs
		v.list, _ = h.listing(c.folder)
		v.down = h.openDown(c.folder, "f.txt", 4)
		h.closeDown()
		v.up = h.openUp(c.folder, "new.txt", 4, 0, false)
		h.closeUp(true)
		v.mkdir = h.mkdir(c.folder, "New", "")
		v.clean = NotFound
		tr := m.Signed(Transfer{Device: device, Dir: Rename, Folder: c.folder, Name: "f.txt"}, c.at+`\f.txt`)
		tr.NewName = "renamed.txt"
		v.rename = Act(fs, tr, uint32('c'), time.Now())
		tr.Dir, tr.NewName = Delete, ""
		v.del = Act(fs, tr, uint32('c'), time.Now())
		if v != c.want {
			t.Errorf("%s:\n got %v\nwant %v", c.what, v, c.want)
		}
		if c.want == no && (m.Has(win+`\New`) || sizeOf(m, c.at+`\f.txt`) != 4) {
			t.Errorf("%s: something changed: %v", c.what, m.Paths())
		}
	}
}

// The full rights delete nothing where a program without rights could put something else at the path. A rename goes by the
// handle, and plain rights are never asked this.
func TestFullRightsDeleteOnlyWhereNobodySteers(t *testing.T) {
	const p = `C:\Program Files\App\f.txt`
	for _, c := range []struct {
		full, steer bool
		dir         byte
		want        Result
	}{{true, true, Delete, Denied}, {true, false, Delete, OK}, {false, true, Delete, OK}, {true, true, Rename, OK}} {
		m := twoPeople(t)
		m.Mkdir(parentOf(p))
		m.Put(p, []byte("text"))
		tr := m.Signed(Transfer{Device: device, Dir: c.dir, Folder: parentOf(p), Name: "f.txt"}, p)
		if c.dir == Rename {
			tr.NewName = "g.txt"
		}
		r := Act(&fullMem{MemFS: m, full: c.full, steer: map[string]bool{p: c.steer}}, tr, onC, time.Now())
		if r != c.want || (sizeOf(m, p) == 4) != (c.want != OK) {
			t.Errorf("%+v: %v, %d", c, r, sizeOf(m, p))
		}
	}
}

// A copy of a whole folder: what is below the base is never reached through a link, and the base is looked at too.
func TestFullRightsAndACopyOfAFolder(t *testing.T) {
	m := twoPeople(t)
	m.ReadOnly = nil
	m.Mkdir(`C:\Windows\x`)
	m.KnownF[KnownDesktop] = `C:\Windows`
	h := &helperState{fs: &fullMem{MemFS: m, full: true}}
	if r := h.openUpIn(KnownDesktop+`\x`, "a.txt", 1, 0, false, KnownDesktop); r != FolderIsALink {
		t.Errorf("a file: %v", r)
	}
	if r := h.mkdir(KnownDesktop+`\x`, "New", KnownDesktop); r != FolderIsALink {
		t.Errorf("a folder: %v", r)
	}
	noParts(t, m, "a copy through a moved Desktop")
}

// An owner may always change who may write to a file: only what the plain rights could have made is the person's.
func TestWhoseTheNewFilesAre(t *testing.T) {
	m := twoPeople(t)
	m.Mkdir(`C:\Program Files\App`)
	fs := &fullMem{MemFS: m, full: true, plain: map[string]bool{docs: true}}
	h := &helperState{fs: fs}
	for i, c := range []struct {
		folder string
		person bool
	}{{KnownDocuments, true}, {`C:\Program Files\App`, false}, {docs, true}, {bob + `\Documents`, false}} {
		for _, make := range []func() Result{
			func() Result { return h.openUp(c.folder, "a.dll", 1, 0, false) },
			func() Result { return h.mkdir(c.folder, fmt.Sprint("New ", i), "") },
		} {
			fs.owner = nil
			if r := make(); r != OK || len(fs.owner) != 1 || fs.owner[0] != c.person {
				t.Errorf("%s: %v, the person's %v", c.folder, r, fs.owner)
			}
			h.closeUp(true)
		}
	}
}

// The folders with ProxyLink's and WireGuard's secrets: no verb, no way in, and nothing that holds one goes away.
func TestOurOwnFoldersStayShut(t *testing.T) {
	const pf = `C:\Program Files`
	key := pf + `\WireGuard\Data`
	m := twoPeople(t)
	m.OursF = []string{key, pf + `\ProxyLink Support`}
	m.Put(key+`\Configurations\a.conf.dpapi`, []byte("key"))
	m.Mkdir(key + `\Configurations`)
	m.Put(pf+`\ProxyLink Support\config.json`, []byte("{}"))
	m.Mkdir(pf + `\ProxyLink Support`)
	m.Mkdir(pf + `\ProxyLink Supporting`)
	m.Mkdir(docs)
	m.Aliases[docs+`\j`] = key
	fs := &fullMem{MemFS: m, full: true, plain: map[string]bool{key: true, key + `\Configurations`: true}}
	h := &helperState{fs: fs}
	for f, name := range map[string]string{key + `\Configurations`: "a.conf.dpapi", pf + `\ProxyLink Support`: "config.json", pf + `\PROXYLINK support`: "config.json", KnownDocuments + `\j\Configurations`: "a.conf.dpapi"} {
		list, _ := h.listing(f)
		if down, up, mk := h.openDown(f, name, 3), h.openUp(f, "x.txt", 1, 0, false), h.mkdir(f, "New", ""); list != Denied || down != Denied || up != Denied || mk != Denied {
			t.Errorf("%s: %v %v %v %v", f, list, down, up, mk)
		}
	}
	for _, p := range []string{pf + `\WireGuard`, key, pf + `\ProxyLink Support`, key + `\Configurations`} {
		for _, dir := range []byte{Delete, Rename} {
			tr := m.Signed(Transfer{Device: device, Dir: dir, Folder: parentOf(p), Name: lastPart(p)}, p)
			if dir == Delete {
				tr.Flags = FlagWhole
			} else {
				tr.NewName = "other"
			}
			if r := Act(fs, tr, onC, time.Now()); r != Denied {
				t.Errorf("%s, %d: %v", p, dir, r)
			}
		}
	}
	if r, _ := h.listing(pf + `\ProxyLink Supporting`); r != OK {
		t.Errorf("a folder that only begins like one: %v", r)
	}
	if r, _ := h.listing(pf); r != OK {
		t.Errorf("Program Files: %v", r)
	}
}

// The plain rights first. The full ones only for what those were denied, once, and never by a service without them.
func TestAnActionIsAskedWithPlainRightsFirst(t *testing.T) {
	type start = func(string) (io.ReadCloser, io.WriteCloser, func(), error)
	for _, c := range []struct {
		what        string
		plain, full Result
		fullErr     error
		none        bool
		want        Result
		asked       string
	}{
		{"done", OK, OK, nil, false, OK, "p"},
		{"denied, then done", Denied, OK, nil, false, OK, "pf"},
		{"denied twice", Denied, Denied, nil, false, Denied, "pf"},
		{"a link", Denied, FolderIsALink, nil, false, FolderIsALink, "pf"},
		{"no administrator", Denied, OK, ErrNoFullRights, false, Denied, "pf"},
		{"no files_wide", Denied, OK, nil, true, Denied, "p"},
		{"in use", InUse, OK, nil, false, InUse, "p"},
		{"nobody knows", HelperFailed, OK, nil, false, HelperFailed, "p"},
	} {
		rg := newRig(t)
		asked := ""
		says := func(who string, r Result, err error) start {
			return func(string) (io.ReadCloser, io.WriteCloser, func(), error) {
				asked += who
				if err != nil {
					return nil, nil, nil, err
				}
				inR, inW := io.Pipe()
				outR, outW := io.Pipe()
				go func() {
					if _, p, err := readPipe(inR, MaxPipe); err == nil {
						writePipe(outW, TAnswer, append(append([]byte{}, p[:4]...), byte(r)))
					}
				}()
				return outR, inW, func() { inR.Close(); outW.Close() }, nil
			}
		}
		s := &Service{session: rg.sid, View: rg.view, Person: MemSID, User: func() (string, error) { return MemSID, nil }, StartActor: says("p", c.plain, nil), StartActorFull: says("f", c.full, c.fullErr)}
		if c.none {
			s.StartActorFull = nil
		}
		tr := ask(actFS(t), Delete, draft)
		tr.Link, tr.Session = rg.link, rg.sid
		if r := s.act(tr, onC, MemSID, time.Now()); r != c.want || asked != c.asked {
			t.Errorf("%s: %v after %q, want %v after %q", c.what, r, asked, c.want, c.asked)
		}
	}
}

// With files_wide a copy goes on behind a locked screen, and so does a new folder; the person is still asked for every block.
func TestFilesGoOnWhileThePCIsLocked(t *testing.T) {
	rg := newRig(t)
	rg.held = func() bool { return true }
	rg.whileLocked = true
	rg.start()
	rg.setDesk("Winlogon")
	data := randBytes(300_000)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "a.bin"}); r != OK {
		t.Fatalf("an upload: %v", r)
	}
	if got, _ := rg.fs.Get(dl + `\a.bin`); string(got) != string(data) {
		t.Error("the file differs")
	}
	if r := rg.mkdir(KnownDownloads, "New", ""); r != OK {
		t.Errorf("a folder: %v", r)
	}
}

// Where the plain rights may add a file and not take that one away, a replace by way of a link is no way round it.
func TestAReplaceAsksForTheFileItself(t *testing.T) {
	m := twoPeople(t)
	m.Mkdir(docs)
	m.Put(docs+`\theirs.txt`, []byte("1"))
	m.Put(docs+`\mine.txt`, []byte("1"))
	h := &helperState{fs: &fullMem{MemFS: m, full: true, plain: map[string]bool{docs: true}, fixed: map[string]bool{"theirs.txt": true}}}
	for _, c := range []struct {
		folder, name string
		want         Result
	}{{KnownDocuments, "theirs.txt", FolderIsALink}, {KnownDocuments, "mine.txt", OK}, {KnownDocuments, "new.txt", OK}, {docs, "theirs.txt", OK}} {
		if r := h.openUp(c.folder, c.name, 1, 0, true); r != c.want {
			t.Errorf("%s, %s: %v, want %v", c.folder, c.name, r, c.want)
		}
		h.closeUp(true)
	}
}
