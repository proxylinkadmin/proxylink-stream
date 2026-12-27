// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"encoding/json"
	"errors"
	"os"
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

func TestNoWayIntoAnotherPersonsProfile(t *testing.T) {
	// a typed path is refused by its words for every change, as on a managed PC
	typed := verbs{Denied, Denied, UploadPlace, UploadPlace, Fields, Fields, Denied}
	known := verbs{Denied, Denied, Denied, Denied, Denied, Denied, Denied}
	for _, c := range []struct {
		what, folder, at, file string
		set                    func(*MemFS)
		want                   verbs
	}{
		{"a full path", bob + `\Documents`, bob + `\Documents`, "secret.txt", nil, typed},
		{"other capitals", `c:\USERS\BOB\documents`, bob + `\Documents`, "secret.txt", nil, typed},
		{"a short name", `C:\Users\BOB~1\Documents`, bob + `\Documents`, "secret.txt", func(fs *MemFS) {
			fs.Aliases[`C:\Users\BOB~1`], fs.ShortNames[`c:\users\bob~1`] = bob, true
		}, typed},
		{"a junction elsewhere on the disk", `C:\j\Documents`, bob + `\Documents`, "secret.txt",
			func(fs *MemFS) { fs.Aliases[`C:\j`] = bob }, typed},
		{"a junction in Downloads", KnownDownloads + `\j`, bob + `\Documents`, "secret.txt",
			func(fs *MemFS) { fs.Aliases[dl+`\j`] = bob + `\Documents` }, known},
		{"Documents redirected there", KnownDocuments, bob + `\Documents`, "secret.txt",
			func(fs *MemFS) { fs.KnownF[KnownDocuments] = bob + `\Documents` }, known},
		{"Documents is a junction there", KnownDocuments, bob + `\Documents`, "secret.txt",
			func(fs *MemFS) { fs.Aliases[docs] = bob + `\Documents` }, known},
		{"below a redirected Documents", KnownDocuments + `\bob\Documents`, bob + `\Documents`, "secret.txt",
			func(fs *MemFS) { fs.KnownF[KnownDocuments] = `C:\Users` }, known},
		{"a profile on no list", `C:\Users\carol`, `C:\Users\carol`, "old.txt", nil, typed},
		{"through Documents, on no list", KnownDocuments + `\carol`, `C:\Users\carol`, "old.txt",
			func(fs *MemFS) { fs.KnownF[KnownDocuments] = `C:\Users` }, known},
		{"a profile that is a link itself", `D:\real`, `D:\real`, "secret.txt", func(fs *MemFS) {
			fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30}
			fs.Mkdir(`D:\real`)
			fs.Put(`D:\real\secret.txt`, []byte("dave's"))
			fs.Aliases[`C:\Users\dave`] = `D:\real`
			fs.People["S-1-5-21-1-2-3-1003"] = `C:\Users\dave`
		}, typed},
	} {
		fs := twoPeople(t)
		if c.set != nil {
			c.set(fs)
		}
		before := fs.Paths()
		if got := every(fs, c.folder, c.at, c.file); got != c.want {
			t.Errorf("%s:\n got %v\nwant %v", c.what, got, c.want)
		}
		if after := fs.Paths(); len(after) != len(before) || fs.Has(c.at+`\New`) {
			t.Errorf("%s: something changed: %v", c.what, after)
		}
		if _, ok := fs.Get(c.at + `\` + c.file); !ok {
			t.Errorf("%s: the file is gone", c.what)
		}
	}
}

// A folder of one's own that has another person's profile inside is not renamed or deleted.
func TestAFolderWithAProfileInItStays(t *testing.T) {
	fs := twoPeople(t)
	fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30}
	fs.Mkdir(`D:\data\people\eve`)
	fs.Mkdir(`D:\data\mine`)
	fs.KnownF[KnownDocuments] = `D:\data`
	fs.People["S-1-5-21-1-2-3-1004"] = `D:\data\people\eve`
	h := &helperState{fs: fs}
	for p, want := range map[string]Result{`D:\data\people`: Denied, `D:\data\people\eve`: Denied, `D:\data\mine`: OK} {
		if r := h.holdsForeign(p); r != want {
			t.Errorf("%s: %v, want %v", p, r, want)
		}
	}
	tr := ask(fs, Rename, `D:\data\people`)
	tr.NewName = "else"
	if r := Act(fs, tr, uint32('d'), time.Now()); r != Denied {
		t.Errorf("rename: %v", r)
	}
	if r := Act(fs, ask(fs, Delete, `D:\data\people`), uint32('d'), time.Now()); r != Denied {
		t.Errorf("delete: %v", r)
	}
	tr = ask(fs, Rename, `D:\data\mine`)
	tr.NewName = "yours"
	if r := Act(fs, tr, uint32('d'), time.Now()); r != OK {
		t.Errorf("one with nobody in it: %v", r)
	}
}

// The nearest profile counts, and the person's own where two are the same.
func TestWhoseFolder(t *testing.T) {
	fs := newRig(t).fs
	fs.Mkdir(`C:\Users`)
	fs.People = map[string]string{MemSID: `C:\Users\anna`, bobSID: bob, "S-1": `C:\Users\anna\guest`, "S-2": `C:\Users\anna`,
		"S-3": `E:\people\anna`}
	h := &helperState{fs: fs}
	for p, want := range map[string]Result{
		`C:\`: OK, `C:\Users`: OK, `C:\Users\`: OK, `C:\Windows`: OK, `C:\Usersx\bob`: OK, `E:\people`: OK,
		`C:\Users\anna`: OK, `C:\Users\anna\Documents`: OK, `C:\Users\anna\guest`: Denied, `C:\Users\anna\guest\x`: Denied,
		`C:\Users\anna2`: Denied, bob: Denied, `c:\users\BOB\x`: Denied, `C:\Users\bobby`: Denied, `C:\Users\Public\x`: OK,
		`C:\Users\Default`: Denied, `E:\people\anna\x`: Denied, `\\server\home\anna`: OK,
	} {
		if r := h.foreign(p); r != want {
			t.Errorf("%s: %v, want %v", p, r, want)
		}
	}
}

// Without the list of profiles there are no files at all.
func TestNoListOfProfilesNoFiles(t *testing.T) {
	type bare struct{ FS }
	unread := twoPeople(t)
	unread.PeopleErr = errors.New("cannot be read")
	unlisted := twoPeople(t)
	delete(unlisted.People, MemSID)
	for what, fs := range map[string]FS{"unreadable": unread, "the person is not on it": unlisted, "a platform without one": bare{twoPeople(t)}} {
		h := &helperState{fs: fs}
		for _, f := range []string{KnownDrives, KnownDownloads, `C:\`, `E:\`, `C:\Users\anna`} {
			if r, _ := h.listing(f); r != HelperFailed {
				t.Errorf("%s: a listing of %s: %v", what, f, r)
			}
		}
		if r := h.openDown(KnownDocuments, "draft.docx", 9); r != HelperFailed {
			t.Errorf("%s: a download: %v", what, r)
		}
		if r := h.openUp(KnownDownloads, "a.txt", 4, 0, false); r != HelperFailed {
			t.Errorf("%s: an upload: %v", what, r)
		}
		if r := h.mkdir(KnownDownloads, "New", ""); r != HelperFailed {
			t.Errorf("%s: a folder: %v", what, r)
		}
	}
	for what, fs := range map[string]*MemFS{"unreadable": unread, "the person is not on it": unlisted} {
		if r := act(fs, renamed(ask(fs, Rename, draft), "new.docx")); r != HelperFailed {
			t.Errorf("%s: a rename: %v", what, r)
		}
		if r := act(fs, ask(fs, Delete, draft)); r != HelperFailed {
			t.Errorf("%s: a delete: %v", what, r)
		}
	}
}

// The list is remembered for a moment only.
func TestTheListIsReadAgain(t *testing.T) {
	fs := twoPeople(t)
	h := &helperState{fs: fs}
	if r := h.foreign(`D:\new`); r != OK {
		t.Fatal(r)
	}
	fs.People["S-1-5-21-1-2-3-1005"] = `D:\new`
	h.people.at = h.people.at.Add(-profilesFor)
	if r := h.foreign(`D:\new`); r != Denied {
		t.Errorf("a profile that is new: %v", r)
	}
	fs.PeopleErr = errors.New("cannot be read")
	h.people.at = h.people.at.Add(-profilesFor)
	if r := h.foreign(`D:\`); r != HelperFailed {
		t.Errorf("a list that can no longer be read: %v", r)
	}
}

// Looking and downloading go everywhere on the PC's own drives, changes into three folders.
func TestLookEverywhereChangeInThreeFolders(t *testing.T) {
	fs := twoPeople(t)
	fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30}
	put := func(at string) { fs.Mkdir(at); fs.Put(at+`\f.txt`, []byte("text")) }
	look := verbs{OK, OK, UploadPlace, UploadPlace, Fields, Fields, NotFound}
	for _, at := range []string{`C:`, `D:`, `D:\work`, `C:\Program Files\App`, `C:\Users`, `C:\Users\Public\Documents`,
		`C:\Users\anna`, `C:\Users\anna\AppData\Roaming\App`, `C:\Users\anna\AppData\Local\Browser`} {
		put(at)
		folder := at
		if len(at) == 2 {
			folder += `\`
		}
		if got := every(fs, folder, at, "f.txt"); got != look {
			t.Errorf("%s:\n got %v\nwant %v", at, got, look)
		}
	}
	// the three, and what is closed inside them
	put(docs + `\PowerShell`)
	inside := verbs{OK, OK, UploadPlace, UploadPlace, Fields, Fields, NotFound}
	if got := every(fs, KnownDocuments+`\PowerShell`, docs+`\PowerShell`, "f.txt"); got != inside {
		t.Errorf("PowerShell:\n got %v\nwant %v", got, inside)
	}
	put(docs + `\a`)
	if got := every(fs, KnownDocuments+`\a`, docs+`\a`, "f.txt"); got != (verbs{OK, OK, OK, OK, OK, NotFound, NotFound}) {
		t.Errorf("a folder in Documents: %v", got) // the delete looks for the name before the rename
	}
	if r := act(fs, ask(fs, Delete, docs+`\a\renamed.txt`)); r != OK || len(fs.Paths()) == 0 {
		t.Errorf("a delete to the bin: %v", r)
	}
	// AppData below a Documents that was redirected to the whole profile
	fs.KnownF[KnownDocuments], fs.KnownF[knownProfile] = `C:\Users\anna`, `C:\Users\anna`
	inside.rename, inside.del = UploadPlace, UploadPlace // seen only where it leads
	if got := every(fs, KnownDocuments+`\AppData\Roaming\App`, `C:\Users\anna\AppData\Roaming\App`, "f.txt"); got != inside {
		t.Errorf("AppData through Documents:\n got %v\nwant %v", got, inside)
	}
	// Startup, for everything
	startup := fs.StartF[0]
	put(startup)
	if r, _ := (&helperState{fs: fs}).listing(startup); r != StartupFolder {
		t.Errorf("Startup: %v", r)
	}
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
	link := base
	link.ID, link.Dir, link.Name, link.Cap = 3, Down, "x.lnk", MaxCap
	for _, c := range []struct {
		what string
		typ  byte
		t    Transfer
		want Result
	}{{"a resume", TTransfer, resume, Fields}, {"a delete for good", TAct, gone, Fields}, {"a shortcut", TTransfer, link, ExplorerFile}} {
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

func TestSupportFileRulesFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/support-file-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Rules []struct{ Direction, Name, Word string }
	}
	if err := json.Unmarshal(b, &fx); err != nil || len(fx.Rules) < 20 {
		t.Fatalf("%v, %d rules", err, len(fx.Rules))
	}
	defer func(v bool) { ExplorerFilesAllowed = v }(ExplorerFilesAllowed)
	for _, allowed := range []bool{false, true} { // the customer's switch is an upload's
		ExplorerFilesAllowed = allowed
		for _, c := range fx.Rules {
			if c.Direction != "download" || CheckName(c.Name) != "" {
				t.Fatalf("not a rule of this fixture: %+v", c)
			}
			fs := newRig(t).fs
			fs.Put(dl+`\`+c.Name, []byte("x"))
			if r := (&helperState{fs: fs}).openDown(KnownDownloads, c.Name, 1); r.String() != c.Word {
				t.Errorf("the helper, %q: %v, want %s", c.Name, r, c.Word)
			}
			tr := Transfer{Device: device, Session: [16]byte{1}, Link: 1, ID: 1, Dir: Down, Folder: KnownDownloads, Name: c.Name, Size: 1, Cap: MaxCap}
			if r := sameAnswer(tr, device, 1, [16]byte{1}); r.String() != c.Word {
				t.Errorf("the service, %q: %v, want %s", c.Name, r, c.Word)
			}
		}
	}
}

// Whatever token the helper was started with, it never serves files as a service account.
func TestNoFilesAsSystem(t *testing.T) {
	for sid := range serviceSIDs {
		fs := twoPeople(t)
		fs.People[sid], fs.Act.SID = `C:\Windows\system32\config\systemprofile`, sid
		h := &helperState{fs: fs}
		for _, f := range []string{KnownDrives, KnownDownloads, `C:\`} {
			if r, _ := h.listing(f); r != HelperFailed {
				t.Errorf("%s, a list of %s: %v", sid, f, r)
			}
		}
		if r := h.openUp(KnownDownloads, "a.txt", 1, 0, false); r != HelperFailed {
			t.Errorf("%s, an upload: %v", sid, r)
		}
		if r := h.openDown(KnownDocuments, "draft.docx", 9); r != HelperFailed {
			t.Errorf("%s, a download: %v", sid, r)
		}
	}
}

// Names that Windows keeps apart, though Go gives them one lower or one upper case.
func TestNamesThatOnlyLookAlike(t *testing.T) {
	names := []string{"irem", "İrem", "ırem"}
	for _, own := range names {
		for _, other := range names {
			if own == other {
				continue
			}
			fs := newRig(t).fs
			fs.People = map[string]string{MemSID: `C:\Users\` + own, bobSID: `C:\Users\` + other}
			h := &helperState{fs: fs}
			if r := h.foreign(`C:\Users\` + own + `\Documents`); r != OK {
				t.Errorf("own %s, other %s, the own: %v", own, other, r)
			}
			if r := h.foreign(`C:\Users\` + other + `\Documents`); r != Denied {
				t.Errorf("own %s, other %s, the other's: %v", own, other, r)
			}
		}
	}
	fs := newRig(t).fs
	fs.People = map[string]string{MemSID: `C:\Users\Ελένη`, bobSID: `C:\Users\Ärger`}
	h := &helperState{fs: fs}
	if a, b := h.foreign(`c:\users\ΕΛΈΝΗ\x`), h.foreign(`c:\users\äRGER\x`); a != OK || b != Denied {
		t.Errorf("other capitals: %v, %v", a, b)
	}
	// where no users' folder stands behind the list, a name in doubt is the other's
	fs = newRig(t).fs
	fs.People = map[string]string{MemSID: `C:\Users\anna`, bobSID: `D:\people\irem`}
	h = &helperState{fs: fs}
	for _, n := range names {
		if r := h.foreign(`D:\people\` + n + `\x`); r != Denied {
			t.Errorf("%s, in doubt: %v", n, r)
		}
	}
}

// In another person's profile a refusal does not say whether the folder exists.
func TestARefusalTellsNothing(t *testing.T) {
	for what, c := range map[string]struct {
		folder string
		set    func(*MemFS)
	}{
		"typed":              {bob, nil},
		"through a junction": {`C:\j`, func(fs *MemFS) { fs.Aliases[`C:\j`] = bob }},
		"through Documents":  {KnownDocuments, func(fs *MemFS) { fs.KnownF[KnownDocuments] = bob }},
		"on no list":         {`C:\Users\carol`, nil},
	} {
		fs := twoPeople(t)
		if c.set != nil {
			c.set(fs)
		}
		h := &helperState{fs: fs}
		for _, sub := range []string{`\Documents`, `\NotThere`, `\NotThere\deeper`} {
			if r, _ := h.listing(c.folder + sub); r != Denied {
				t.Errorf("%s, a list of %s: %v", what, sub, r)
			}
			if r := h.openDown(c.folder+sub, "a.txt", 1); r != Denied {
				t.Errorf("%s, a download from %s: %v", what, sub, r)
			}
		}
	}
	// below the base of a folder's copy, where each part is opened by itself
	fs := twoPeople(t)
	fs.KnownF[KnownDocuments] = `C:\Users`
	h := &helperState{fs: fs}
	for _, sub := range []string{`\bob\Documents`, `\bob\NotThere`} {
		if r := h.openUpIn(KnownDocuments+sub, "a.txt", 1, 0, false, KnownDocuments); r != Denied {
			t.Errorf("an upload of a copy, %s: %v", sub, r)
		}
		if r := h.mkdir(KnownDocuments+sub, "New", KnownDocuments); r != Denied {
			t.Errorf("a folder of a copy, %s: %v", sub, r)
		}
		if r := act(fs, fs.Signed(Transfer{Device: device, Dir: Delete, Folder: KnownDocuments + sub, Name: "secret.txt"}, bobsFile)); r != Denied {
			t.Errorf("a delete, %s: %v", sub, r)
		}
	}
	// the person's own, and everywhere else, the word stays
	h = &helperState{fs: twoPeople(t)}
	for _, f := range []string{KnownDownloads + `\NotThere`, `C:\NotThere`, `C:\Users\anna\NotThere`} {
		if r, _ := h.listing(f); r != NotFound {
			t.Errorf("%s: %v", f, r)
		}
	}
}

// Documents on a company's share stays; on a share of this same PC it is refused.
func TestAShareOfThisSamePC(t *testing.T) {
	for server, want := range map[string]Result{"fileserver": OK, "fileserver.example.test": OK, "192.0.2.8": OK,
		"localhost": NetworkPath, "ANNAS-PC": NetworkPath, "annas-pc.example.test": NetworkPath, "127.0.0.1": NetworkPath, "192.0.2.7": NetworkPath} {
		fs := twoPeople(t)
		at := `\\` + server + `\Users\bob\Documents`
		fs.Mkdir(at)
		fs.Put(at+`\secret.txt`, []byte("bob's"))
		fs.KnownF[KnownDocuments] = at
		got := every(fs, KnownDocuments, at, "secret.txt")
		if want == OK && (got.list != OK || got.down != OK || got.up != OK || got.mkdir != OK) {
			t.Errorf("%s: %v", server, got)
		}
		if want != OK && got != (verbs{want, want, want, want, want, want, want}) {
			t.Errorf("%s: %v", server, got)
		}
	}
}

func TestWhichServerIsThisPC(t *testing.T) {
	names, addrs, _ := NewMemFS().ThisPC()
	for server, want := range map[string]bool{
		"localhost": true, "LocalHost.": true, "a.localhost": true, "localhost@SSL": true, "localhost@8080": true, "": true,
		"127.0.0.1": true, "127.9.9.9": true, "127.1": true, "2130706433": true, "0x7f000001": true, "0x7f.0.0.0x1": true, "0.0.0.0": true,
		"--1.ipv6-literal.net": true, "0--1.ipv6-literal.net": true, "2001-db8--7.ipv6-literal.net": true, "2001-db8--7s4.ipv6-literal.net": true,
		"nonsense.ipv6-literal.net": true, "::1": true, "[::1]": true, "::ffff:127.0.0.1": true, "192.0.2.7": true,
		"annas-pc": true, "Annas-PC.": true, "annas-pc.local": true, "ANNAS-PC.EXAMPLE.TEST": true,
		"annas-pc.other.test": true, "annas-pc.home": true, "annas-pc.lan": true, "Annas-PC.fritz.box": true, "annas-pc.home@SSL@443": true,
		"annas-pc2": false, "annas-pc2.home": false, "x.annas-pc.home": false, "fileserver": false, "192.0.2.70": false, "2001-db8--8.ipv6-literal.net": false,
		"10.0.0.1": false, "server1": false, "nas.home": false, "localhost.example.test": false,
	} {
		if got := thisPC(server, names, addrs); got != want {
			t.Errorf("%q: %v", server, got)
		}
	}
}

// Documents on a share of this same PC: the word does not say what exists there.
func TestAShareOfThisSamePCTellsNothing(t *testing.T) {
	for _, server := range []string{"localhost", "annas-pc.home"} {
		fs := twoPeople(t)
		at := `\\` + server + `\Users\bob\Documents`
		fs.Mkdir(at + `\Private`)
		fs.KnownF[KnownDocuments] = at
		h := &helperState{fs: fs}
		for _, sub := range []string{`\Private`, `\NotThere`} {
			if r, _ := h.listing(KnownDocuments + sub); r != NetworkPath {
				t.Errorf("%s%s: %v", server, sub, r)
			}
		}
	}
	fs := twoPeople(t) // a company's share still says it
	fs.Mkdir(`\\fileserver\docs`)
	fs.KnownF[KnownDocuments] = `\\fileserver\docs`
	if r, _ := (&helperState{fs: fs}).listing(KnownDocuments + `\NotThere`); r != NotFound {
		t.Errorf("a company's share: %v", r)
	}
}

// movedFS: a folder that is moved between the look at it and the making in it.
type movedFS struct {
	*MemFS
	to string
}

type movedDir struct {
	*memDir
	to string
}

type movedPart struct {
	PartFile
	to string
}

func (m movedFS) OpenDir(p string) (Dir, error) {
	d, err := m.MemFS.OpenDir(p)
	if err != nil {
		return nil, err
	}
	return movedDir{d.(*memDir), m.to}, nil
}

func (d movedDir) CreateNew(n string) (PartFile, error) {
	f, err := d.memDir.CreateNew(n)
	if err != nil {
		return nil, err
	}
	return movedPart{f, d.to + `\` + n}, nil
}

func (p movedPart) FinalPath() (string, error) { return p.to, nil }

// The part is looked at after it was made: here only the profile rule is left to refuse it.
func TestAPartMovedIntoAProfile(t *testing.T) {
	fs := twoPeople(t)
	fs.KnownF[KnownDocuments] = `C:\Users`
	h := &helperState{fs: movedFS{fs, bob + `\Documents`}}
	if r := h.openUp(KnownDocuments+`\anna`, "n.txt", 4, 0, false); r != Denied {
		t.Errorf("%v", r)
	}
	noParts(t, fs, "moved into bob's profile")
}
