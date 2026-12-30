// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// Folders on the PC: make-folder (Dir 3), the batch base, its rules and the
// listing's k and c, on MemFS.

const (
	docsP   = `C:\Users\anna\Documents`
	deskP   = `C:\Users\anna\Desktop`
	tagJunc = reparseTagMountPoint
	tagLink = reparseTagSymlink
	tagOD   = 0x9000001A // IO_REPARSE_TAG_CLOUD_1: OneDrive Files On-Demand, no name surrogate
)

func folderRig(t *testing.T) (*rig, *helperState) {
	rg := newRig(t)
	return rg, &helperState{fs: rg.fs}
}

// ---- names and the signed transfer -----------------------------------------

func TestFF5FolderNameRule(t *testing.T) {
	for n, want := range map[string]string{
		"Invoices":       "",
		"Τιμολόγια 2026": "",
		"x.{645FF040-5081-101B-9F08-00AA002F954E}":             RefShellFolder,
		"x.{645ff040-5081-101b-9f08-00aa002f954e}":             RefShellFolder,
		"Control Panel.{21EC2020-3AEA-1069-A2DD-08002B30309D}": RefShellFolder,
		"{645FF040-5081-101B-9F08-00AA002F954E}":               "", // no dot: no extension, Explorer shows a folder
		"x.{645FF040-5081-101B-9F08-00AA002F954G}":             "",
		"x.{645FF040-5081-101B-9F08-00AA002F954E}.txt":         "",
		"setup.exe.local": strict(RefLoadedFile, ""), // DotLocal redirection beside setup.exe
		"desktop.ini":     strict(RefExplorerFile, ""),
		"x.lnk":           strict(RefExplorerFile, ""),
		"a.":              RefTrailing,
		"CON":             RefReserved,
	} {
		if got := CheckFolderName(n); got != want {
			t.Errorf("CheckFolderName(%q) = %q, want %q", n, got, want)
		}
	}
}

func TestMakeFolderTransferRules(t *testing.T) {
	var s [16]byte
	ok := Transfer{Device: "d", Link: 1, Session: s, ID: 1, Dir: MakeFolder, Folder: KnownDownloads, Name: "Invoices"}
	if err := ok.Check("d", 1, s); err != nil {
		t.Fatal(err)
	}
	if ok.body()[len(labelTransfer)] != version {
		t.Fatal("a transfer with no base must keep version 1 byte for byte")
	}
	bad := []Transfer{ok, ok, ok, ok, ok, ok, ok, ok}
	bad[0].Size, bad[0].Cap = 1, 1
	bad[1].Replace = true
	bad[2].Name = "x.{645FF040-5081-101B-9F08-00AA002F954E}"
	bad[3].Folder, bad[3].Name = KnownDocuments, "PowerShell"
	bad[4].Folder = strict(`C:\Users\anna`, `\\host\share`)
	bad[5].Folder = KnownDownloads + `\` + strings.Repeat("a", MaxFolderBytes-len(KnownDownloads)-2)
	bad[6].Base = uint16(len(KnownDownloads) + 1)
	bad[7].Dir = 4
	for i, b := range bad {
		if err := b.Check("d", 1, s); err != ErrFields {
			t.Errorf("row %d: %v, want fields", i, err)
		}
	}
	// a base survives the signature and is checked
	pub, priv := testKey()
	in := Transfer{Device: "d", Link: 1, Session: s, ID: 2, Dir: Up, Folder: KnownDownloads + `\A\B`, Name: "f.txt", Size: 1, Cap: 1, Base: uint16(len(KnownDownloads))}
	out, err := ParseTransfer(pub, in.Sign(priv))
	if err != nil || out.Base != in.Base || out.Check("d", 1, s) != nil {
		t.Fatalf("%v %+v", err, out)
	}
	// a changed base is another signature
	w := in.Sign(priv)
	in.Base = uint16(len(KnownDownloads + `\A`))
	if bytes.Equal(w, in.Sign(priv)) {
		t.Fatal("the base is not signed")
	}
}

// ---- the helper: make one folder --------------------------------------------

func TestMkdirMakesOneLevelAndMergesAPlainFolder(t *testing.T) {
	rg, h := folderRig(t)
	if r := h.mkdir(KnownDownloads, "Invoices", ""); r != OK {
		t.Fatal(r)
	}
	if !rg.fs.Has(dl + `\Invoices`) {
		t.Fatal("not made")
	}
	if r := h.mkdir(KnownDownloads, "invoices", ""); r != Exists {
		t.Fatalf("an existing plain folder of that name (any case): %v, want exists (merged)", r)
	}
	// never more than one level, never implicitly
	if r := h.mkdir(KnownDownloads+`\missing`, "x", ""); r != NotFound {
		t.Fatalf("a missing parent: %v", r)
	}
	if rg.fs.Has(dl+`\missing`) || rg.fs.Has(dl+`\missing\x`) {
		t.Fatal("a missing parent was made")
	}
	// resolve never creates: a file into a missing folder is not_found
	if r := h.openUp(KnownDownloads+`\nothere`, "a.txt", 1, 0, false); r != NotFound {
		t.Fatalf("an upload into a missing folder: %v", r)
	}
	if rg.fs.Has(dl + `\nothere`) {
		t.Fatal("an upload made its folder")
	}
}

func TestMkdirCollisions(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Put(dl+`\report`, []byte("a file"))
	if r := h.mkdir(KnownDownloads, "report", ""); r != NotAFolder {
		t.Fatalf("a file in the way: %v", r)
	}
	// a junction (an alias that is no 8.3 name) to another allowed folder
	fs.Mkdir(dl + `\other`)
	fs.Aliases[dl+`\junc`] = dl + `\other`
	if r := h.mkdir(KnownDownloads, "junc", ""); r != FolderIsALink {
		t.Fatalf("a junction in the way: %v", r)
	}
	// a folder carrying a name-surrogate tag (a symbolic link to a folder)
	fs.Mkdir(dl + `\sym`)
	fs.Tags[strings.ToLower(dl+`\sym`)] = tagLink
	if r := h.mkdir(KnownDownloads, "sym", ""); r != FolderIsALink {
		t.Fatalf("a symbolic link in the way: %v", r)
	}
	// A OneDrive cloud-tag folder is a plain folder: merged, never "a link"
	fs.Mkdir(dl + `\Synced`)
	fs.Tags[strings.ToLower(dl+`\Synced`)] = tagOD
	if r := h.mkdir(KnownDownloads, "Synced", ""); r != Exists {
		t.Fatalf("a cloud-tag folder: %v, want exists", r)
	}
	if r := h.mkdir(KnownDownloads+`\Synced`, "inside", KnownDownloads); r != OK {
		t.Fatalf("a folder made below a cloud-tag folder in a batch: %v", r)
	}
}

// A name that is another folder's 8.3 alias is never merged into it.
func TestMkdirAnEightDotThreeAliasIsNotTheFolderNamed(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Mkdir(dl + `\Invoices 2023`)
	fs.Aliases[dl+`\INVOIC~1`] = dl + `\Invoices 2023`
	fs.ShortNames[strings.ToLower(dl+`\INVOIC~1`)] = true
	if r := h.mkdir(KnownDownloads, "INVOIC~1", ""); r != ExistsUnderAnotherName {
		t.Fatalf("got %v, want exists_under_another_name", r)
	}
	// and a batch never walks through the alias either
	data := []byte("q1")
	if r := h.openUpIn(KnownDownloads+`\INVOIC~1`, "q1.pdf", uint64(len(data)), 0, false, KnownDownloads); r != ExistsUnderAnotherName {
		t.Fatalf("a batch path through an 8.3 alias: %v", r)
	}
	for _, p := range fs.Paths() {
		if strings.Contains(p, "Invoices 2023") {
			t.Fatalf("something was written into the other folder: %s", p)
		}
	}
}

// PowerShell's folders are never made where the RESOLVED parent is
// Documents, whatever words reached it.
func TestMkdirPowerShellBelowTheResolvedDocuments(t *testing.T) {
	rg, h := folderRig(t)
	if r := h.mkdir(KnownDocuments, "WindowsPowerShell", ""); r != UploadPlace {
		t.Fatalf("by the words: %v", r)
	}
	// Desktop redirected onto Documents: the words say Desktop
	rg.fs.KnownF[KnownDesktop] = docsP
	if r := h.mkdir(KnownDesktop, "PowerShell", ""); r != UploadPlace {
		t.Fatalf("through a redirected Desktop: %v", r)
	}
	if rg.fs.Has(docsP + `\PowerShell`) {
		t.Fatal("made")
	}
	// a name refused as a folder (the helper's own gate, after the worker's)
	if r := h.mkdir(KnownDownloads, "x.{645FF040-5081-101B-9F08-00AA002F954E}", ""); r != ExplorerFile {
		t.Fatalf("a shell-object name: %v", r)
	}
}

// Refused on the RESOLVED path, before anything is made.
func TestPathTooLongForWindows(t *testing.T) {
	rg, h := folderRig(t)
	seg := strings.Repeat("d", 60)
	parent, words := dl, KnownDownloads
	for i := 0; i < 3; i++ { // dl is 24 units; 24 + 3*61 = 207
		parent, words = parent+`\`+seg, words+`\`+seg
		rg.fs.Mkdir(parent)
	}
	ok := strings.Repeat("e", MaxFolderPathUnits-len(parent)-1)
	if r := h.mkdir(words, ok, ""); r != OK {
		t.Fatalf("exactly %d units: %v", MaxFolderPathUnits, r)
	}
	if r := h.mkdir(words, ok+"e", ""); r != PathTooLong {
		t.Fatalf("one past: %v", r)
	}
	if rg.fs.Has(parent + `\` + ok + "e") {
		t.Fatal("made past the limit")
	}
	// a file: 259, counted with its part name: an
	// interrupted upload never leaves a part Explorer cannot remove
	name := strings.Repeat("f", MaxFilePathUnits-len(parent)-1-len(PartSuffix))
	if r := h.openUp(words, name, 1, 0, false); r != OK {
		t.Fatalf("a part of exactly %d: %v", MaxFilePathUnits, r)
	}
	h.closeUp(true)
	if r := h.openUp(words, name+"f", 1, 0, false); r != PathTooLong {
		t.Fatalf("a part one past: %v", r)
	}
	if r := h.openUp(words, strings.Repeat("f", MaxFilePathUnits-len(parent)-1), 1, 0, false); r != PathTooLong {
		t.Fatalf("a final name of exactly %d, its part past it: %v", MaxFilePathUnits, r)
	}
	// counted in UTF-16 units, not bytes: Greek is 2 bytes and 1 unit
	g := strings.Repeat("α", MaxFolderPathUnits-len(parent)-1)
	if r := h.mkdir(words, g, ""); r != OK {
		t.Fatalf("Greek of exactly the limit in units: %v", r)
	}
}

// A folder we made that lands where it may not is removed by OUR
// handle, only while empty; never by a path.
func TestMkdirUndoOnlyOursAndEmpty(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	startup := fs.StartF[0]
	fs.MadeFinalForTest = func(p string) string { return startup + `\` + p[strings.LastIndexByte(p, '\\')+1:] }
	if r := h.mkdir(KnownDownloads, "a", ""); r != StartupFolder {
		t.Fatalf("got %v", r)
	}
	if fs.Has(dl + `\a`) {
		t.Fatal("not undone")
	}
	// something written into it before the undo: it stays, and that is said
	fs.MadeFinalForTest = func(p string) string {
		fs.Put(p+`\planted.txt`, []byte("x"))
		return startup + `\b`
	}
	if r := h.mkdir(KnownDownloads, "b", ""); r != FolderLeft {
		t.Fatalf("got %v, want folder_made_not_removed", r)
	}
	if !fs.Has(dl + `\b`) {
		t.Fatal("a non-empty folder was removed")
	}
	if _, ok := fs.Get(dl + `\b\planted.txt`); !ok {
		t.Fatal("what was in it is gone")
	}
}

func TestMkdirOtherRefusals(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.KnownF[KnownDownloads] = `E:\` // FAT32: the files inside could not carry the mark
	if r := h.mkdir(KnownDownloads, "a", ""); r != NoMotW {
		t.Fatalf("FAT32: %v", r)
	}
	rg.fs.KnownF[KnownDownloads] = dl
	rg.fs.ReadOnly = append(rg.fs.ReadOnly, dl+`\locked`)
	rg.fs.Mkdir(dl + `\locked`)
	if r := h.mkdir(KnownDownloads+`\locked`, "a", ""); r != Denied {
		t.Fatalf("a folder the user may not write: %v", r)
	}
	// one up at a time inside the helper too
	if r := h.openUp(KnownDownloads, "f.txt", 3, 0, false); r != OK {
		t.Fatal(r)
	}
	if r := h.mkdir(KnownDownloads, "c", ""); r != Busy {
		t.Fatalf("beside an open upload: %v", r)
	}
	h.closeUp(true)
}

// ---- the swap race ------------------------------------------------------

// Between the make-folder's end and the next file, a process of the user
// swaps the folder we made for a junction to another folder (here one the
// upload rules allow: no escape, a redirect). Without a base the file
// follows the junction and lands there, and "done" is said: what the base is
// about. With the batch's base it is refused and nothing is written anywhere.
func TestFF2ASwapBetweenMkdirAndTheNextFileIsRefusedNotFollowed(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Mkdir(dl + `\elsewhere`)
	data := randBytes(5_000)
	sum := sha256.Sum256(data)
	upload := func(base string) Result {
		if r := h.openUpIn(KnownDownloads+`\Invoices`, "q1.pdf", uint64(len(data)), 0, false, base); r != OK {
			return r
		}
		h.upFile.WriteAt(data, 0)
		return h.finish(sum[:], false)
	}
	if r := h.mkdir(KnownDownloads, "Invoices", KnownDownloads); r != OK {
		t.Fatal(r)
	}
	// the swap: the made folder renamed away, a junction in its place
	fs.Aliases[dl+`\Invoices`] = dl + `\elsewhere`
	if r := upload(KnownDownloads); r != FolderIsALink {
		t.Fatalf("with the base: %v, want folder_is_a_link", r)
	}
	if _, ok := fs.Get(dl + `\elsewhere\q1.pdf`); ok {
		t.Fatal("written through the junction")
	}
	for _, p := range fs.Paths() {
		if strings.HasSuffix(p, "q1.pdf"+PartSuffix) {
			t.Fatalf("a part was left: %s", p)
		}
	}
	// a nested make-folder in the batch is refused the same way
	if r := h.mkdir(KnownDownloads+`\Invoices`, "2024", KnownDownloads); r != FolderIsALink {
		t.Fatalf("a nested make-folder through the swap: %v", r)
	}
	if fs.Has(dl + `\elsewhere\2024`) {
		t.Fatal("made through the junction")
	}
	// the contrast: an upload with no base (as before folders) follows it
	if r := upload(""); r != OK {
		t.Fatalf("without a base: %v", r)
	}
	if _, ok := fs.Get(dl + `\elsewhere\q1.pdf`); !ok {
		t.Fatal("the contrast row: without a base the file should have followed the junction")
	}
}

// A symbolic link to Startup swapped in below the base: refused as a link,
// before the resolved check would even have had to catch it.
func TestFF2AJunctionToStartupBelowTheBase(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.Aliases[dl+`\Invoices`] = rg.fs.StartF[0]
	if r := h.openUpIn(KnownDownloads+`\Invoices`, "run.txt", 1, 0, false, KnownDownloads); r != FolderIsALink {
		t.Fatalf("got %v", r)
	}
}

// ---- end to end: worker, service, helper over a real files connection ------

// A whole copy: a tree with nested and empty folders, Greek
// names, many files, copied folder by folder, depth first, every file
// through the PC's own checks, as a batch (base = the target).
func TestAFolderTreeArrivesWhole(t *testing.T) {
	rg := newRig(t)
	rg.start()
	type node struct {
		folder string // below Downloads, "" = the target itself
		name   string
		dir    bool
		data   []byte
	}
	tree := []node{
		{"", "Invoices", true, nil},
		{`Invoices`, "τιμολόγιο 1.pdf", false, randBytes(40_000)},
		{`Invoices`, "2024", true, nil},
		{`Invoices\2024`, "Q1", true, nil},
		{`Invoices\2024\Q1`, "empty at the bottom", true, nil},
		{`Invoices\2024\Q1`, "a 😀 file.txt", false, randBytes(17)},
		{`Invoices`, "Κενός φάκελος", true, nil},
	}
	for i := 0; i < 30; i++ {
		tree = append(tree, node{`Invoices\2024`, "f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + ".bin", false, randBytes(100 + i*37)})
	}
	for _, n := range tree {
		folder := KnownDownloads
		if n.folder != "" {
			folder += `\` + n.folder
		}
		if n.dir {
			if r := rg.mkdir(folder, n.name, KnownDownloads); r != OK {
				t.Fatalf("make %s\\%s: %v", n.folder, n.name, r)
			}
			continue
		}
		if _, r := rg.upload(n.data, upOpts{folder: folder, name: n.name, base: KnownDownloads}); r != OK {
			t.Fatalf("upload %s\\%s: %v", n.folder, n.name, r)
		}
	}
	for _, n := range tree {
		p := dl + `\` + n.name
		if n.folder != "" {
			p = dl + `\` + n.folder + `\` + n.name
		}
		if n.dir {
			if !rg.fs.Has(p) {
				t.Fatalf("folder missing: %s", p)
			}
			continue
		}
		got, ok := rg.fs.Get(p)
		if !ok || sha256.Sum256(got) != sha256.Sum256(n.data) {
			t.Fatalf("file missing or different: %s", p)
		}
		if mark, ok := rg.fs.Stream(p, "Zone.Identifier"); !ok || string(mark) != MotW {
			t.Fatalf("no mark: %s", p)
		}
	}
	// merging into the same tree again: the folders answer exists
	if r := rg.mkdir(KnownDownloads, "Invoices", KnownDownloads); r != Exists {
		t.Fatalf("again: %v", r)
	}
	if rg.svc.Counts.Folders == 0 || rg.worker.Counts.Folders == 0 {
		t.Fatal("not counted")
	}
}

// A make-folder is not started while the PC is locked or in the hold
// after a secure desktop; it is answered locked (the batch pauses) and
// nothing is made.
func TestFF8aMakeFolderWaitsForTheGate(t *testing.T) {
	rg := newRig(t)
	var held atomic.Bool
	rg.held = held.Load
	rg.start()
	rg.setDesk("Winlogon")
	if r := rg.mkdir(KnownDownloads, "a", ""); r != Locked {
		t.Fatalf("locked: %v", r)
	}
	rg.setDesk("Default")
	held.Store(true)
	if r := rg.mkdir(KnownDownloads, "b", ""); r != WaitingForClick {
		t.Fatalf("in the hold: %v", r)
	}
	if _, r := rg.upload([]byte("x"), upOpts{folder: KnownDownloads, name: "x.txt"}); r != WaitingForClick {
		t.Fatalf("an upload in the hold: %v", r)
	}
	if rg.fs.Has(dl+`\a`) || rg.fs.Has(dl+`\b`) {
		t.Fatal("made while the gate was shut")
	}
	held.Store(false)
	if r := rg.mkdir(KnownDownloads, "c", ""); r != OK {
		t.Fatalf("open again: %v", r)
	}
	if BatchEffect(Locked, false) != BatchPauses || BatchEffect(WaitingForClick, true) != BatchPauses {
		t.Fatal("locked and waiting_for_click must pause a batch, never end it")
	}
}

// The service: a make-folder beside an open upload is busy (the up slot).
func TestServiceMakeFolderTakesTheUpSlot(t *testing.T) {
	rg := newRig(t)
	rg.start()
	up := Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: 901, Dir: Up, Folder: KnownDownloads, Name: "open.txt", Size: 10, Cap: 10}
	if r, _ := rg.svc.Handle(TTransfer, up.Sign(rg.gpriv)); r != OK {
		t.Fatal(r)
	}
	mk := Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: 902, Dir: MakeFolder, Folder: KnownDownloads, Name: "a"}
	if r, _ := rg.svc.Handle(TTransfer, mk.Sign(rg.gpriv)); r != Busy {
		t.Fatalf("got %v", r)
	}
	if r, _ := rg.svc.Handle(TTransfer, mk.Sign(rg.gpriv)); r != Replayed {
		t.Fatalf("one try per signature: %v", r)
	}
}

// ---- the listing: k and c --------------------------------------------

func TestListingSaysLinksAndCloudOnly(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Mkdir(dl + `\plain`)
	fs.Mkdir(dl + `\od`)
	fs.Tags[strings.ToLower(dl+`\od`)] = tagOD
	fs.Mkdir(dl + `\odfolder-online-only`)
	fs.Tags[strings.ToLower(dl+`\odfolder-online-only`)] = tagOD
	fs.Recall[strings.ToLower(dl+`\odfolder-online-only`)] = true
	fs.Mkdir(dl + `\My Music`)
	fs.Tags[strings.ToLower(dl+`\My Music`)] = tagJunc
	fs.Mkdir(dl + `\target`)
	fs.Aliases[dl+`\junc`] = dl + `\target`
	fs.Put(dl+`\cloud.docx`, []byte("x"))
	fs.Recall[strings.ToLower(dl+`\cloud.docx`)] = true
	fs.Put(dl+`\local.txt`, []byte("x"))
	r, b := h.listing(KnownDownloads)
	if r != OK {
		t.Fatal(r)
	}
	var out struct{ E []Entry }
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]Entry{}
	for _, e := range out.E {
		got[e.Name] = e
	}
	for name, want := range map[string][2]bool{ // {k, c}
		"plain": {false, false}, "od": {false, false}, "odfolder-online-only": {false, true},
		"My Music": {true, false}, "junc": {true, false}, "cloud.docx": {false, true}, "local.txt": {false, false},
	} {
		e, ok := got[name]
		if !ok || e.Link != want[0] || e.Cloud != want[1] {
			t.Errorf("%s: %+v (listed %v), want k=%v c=%v", name, e, ok, want[0], want[1])
		}
	}
	// an entry with neither carries neither key (older pages read the same bytes)
	if bytes.Contains(b, []byte(`"n":"local.txt","s":1,"m":"`)) == false || bytes.Contains(b, []byte(`"k":false`)) || bytes.Contains(b, []byte(`"c":false`)) {
		t.Fatalf("listing bytes: %s", b)
	}
}

// The PC says when a folder is synced by a cloud engine
// (OneDrive), pinned or online-only: per entry ("y") and for the LISTED folder
// itself (the answer's "y"), from the tag of the folder's own handle. A KFM
// Desktop with no subfolders has no entry the page could read it from.
func TestListingSaysSyncedFolders(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Mkdir(dl + `\pinned`)
	fs.Tags[strings.ToLower(dl+`\pinned`)] = tagOD // pinned: the tag, no recall attribute
	fs.Mkdir(dl + `\online`)
	fs.Tags[strings.ToLower(dl+`\online`)] = 0x9000301A // CLOUD_3: another provider number
	fs.Recall[strings.ToLower(dl+`\online`)] = true
	fs.Mkdir(dl + `\plain`)
	fs.Mkdir(dl + `\junction`)
	fs.Tags[strings.ToLower(dl+`\junction`)] = tagJunc
	fs.Put(dl+`\synced.txt`, []byte("x"))
	fs.Tags[strings.ToLower(dl+`\synced.txt`)] = tagOD
	r, b := h.listing(KnownDownloads)
	if r != OK {
		t.Fatal(r)
	}
	var out struct {
		E []Entry
		Y bool `json:"y"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Y || bytes.Contains(b, []byte(`"y":false`)) {
		t.Fatalf("Downloads is not synced: %s", b)
	}
	want := map[string][3]bool{ // {y, k, c}
		"pinned": {true, false, false}, "online": {true, false, true}, "plain": {false, false, false},
		"junction": {false, true, false}, "synced.txt": {true, false, false},
	}
	for _, e := range out.E {
		w := want[e.Name]
		if e.Synced != w[0] || e.Link != w[1] || e.Cloud != w[2] {
			t.Errorf("%s: %+v, want y=%v k=%v c=%v", e.Name, e, w[0], w[1], w[2])
		}
	}
	// the listed folder's own tag: inside it, the answer says y
	for _, sub := range []string{`pinned`, `online`} {
		r, b = h.listing(KnownDownloads + `\` + sub)
		if r != OK || !bytes.Contains(b, []byte(`"y":true`)) {
			t.Fatalf("%s: %v %s", sub, r, b)
		}
	}
	if r, b = h.listing(KnownDownloads + `\plain`); r != OK || bytes.Contains(b, []byte(`"y"`)) {
		t.Fatalf("plain: %v %s", r, b)
	}
	// the family and nothing else: never a name surrogate, never another tag
	for tag, want := range map[uint32]bool{0x9000001A: true, 0x9000101A: true, 0x9000F01A: true,
		0xA0000003: false, 0xA000000C: false, 0x8000001B: false, 0x9000001B: false, 0x0: false, 0x9001001A: false} {
		if isCloudTag(tag) != want || isCloudTag(tag) && isNameSurrogate(tag) {
			t.Errorf("isCloudTag(%#x) = %v", tag, isCloudTag(tag))
		}
	}
}

// ---- what an answer does to the rest of a batch -----------------------

func TestBatchStopper(t *testing.T) {
	var b BatchStopper
	seq := []struct {
		r      Result
		target bool
		want   BatchAct
	}{
		{Exists, false, BatchGoesOn},
		{ExplorerFile, false, BatchGoesOn},
		{Denied, false, BatchGoesOn},
		{Denied, false, BatchGoesOn},
		{OK, false, BatchGoesOn}, // breaks the run
		{Denied, false, BatchGoesOn},
		{Locked, false, BatchPauses}, // neither counts nor breaks it
		{Denied, false, BatchGoesOn},
		{Denied, false, BatchStops}, // three in a row
		{Denied, true, BatchStops},  // on the target at once
		{DiskFull, false, BatchStops},
		{NoMotW, false, BatchStops},
		{FolderIsALink, false, BatchGoesOn},
		{PathTooLong, false, BatchGoesOn},
		{SessionEnded, false, BatchStops},
		// about the session or the protocol, never the item
		{BadAuth, false, BatchStops},
		{NotThis, false, BatchStops},
		{BadFrame, false, BatchStops},
		{BadMAC, false, BatchStops},
		{NotActive, false, BatchStops},
		{FolderLeft, false, BatchStops}, // a race somebody is running
		// on the target, every later request would answer the same
		{NotFound, false, BatchGoesOn},
		{NotFound, true, BatchStops},
		{NotAFolder, true, BatchStops},
		{FolderIsALink, true, BatchStops},
		{ExistsUnderAnotherName, false, BatchGoesOn},
		{ExistsUnderAnotherName, true, BatchStops},
		{PathTooLong, true, BatchStops},
		{Exists, true, BatchGoesOn}, // the target exists: merged into
	}
	for i, s := range seq {
		if got := b.Next(s.r, s.target); got != s.want {
			t.Fatalf("step %d (%v, target %v): %v, want %v", i, s.r, s.target, got, s.want)
		}
	}
}

// The new words are appended: every older number keeps its word.
func TestResultWordsAppendedAtTheEnd(t *testing.T) {
	if ExplorerFile != 34 || NotAFolder != 35 || FolderIsALink != 36 || PathTooLong != 37 || FolderLeft != 38 || WaitingForClick != 39 || WaitingForClick.String() != "waiting_for_click" ||
		NotAsListed != 40 || InUse != 41 || FolderNotEmpty != 42 || NoRecycleBin != 43 || DeletedNotInBin != 44 || DeletedNotInBin.String() != "deleted_not_in_bin" ||
		TooBigForBin != 45 || TooBigForBin.String() != "too_big_for_bin" || FolderPartlyDeleted != 46 || FolderPartlyDeleted.String() != "folder_partly_deleted" || resultCount != 47 {
		t.Fatal("a result number moved")
	}
	for r := Result(0); r < resultCount; r++ {
		if strings.HasPrefix(r.String(), "result_") {
			t.Fatalf("%d has no word", r)
		}
	}
}

func testKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return pub, priv
}

// Measured on Windows 11: Controlled Folder Access answers a
// create it refuses with "not found"; relative to a folder we hold it can
// only be a refusal, said as denied (the counted word).
func TestCreateNotFoundIsDenied(t *testing.T) {
	if createErr(ErrNotFound) != ErrDenied || createErr(ErrExists) != ErrExists || createErr(nil) != nil {
		t.Fatal("createErr")
	}
}
