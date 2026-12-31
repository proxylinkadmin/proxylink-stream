// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"strings"
	"testing"
	"time"
)

// The table of names and places (rules_wide.go) is one for both programs, and these
// tests run with each. testdata/names.json is the strict table of the programs before that (0.1.3 and
// the support program up to 0.2.1): the server still judges those by it, so the file stays as it is
// and nothing here writes it.
func namesFile() string { return "testdata/names-managed.json" }

// onDisk: a file or a folder is there.
func onDisk(fs *MemFS, p string) bool {
	_, file := fs.Get(p)
	return file || fs.Has(p)
}

// On a managed PC a change goes wherever Windows lets the signed-in
// user write, of any kind of file. On a support PC too.
func TestAnyPlaceAndAnyKind(t *testing.T) {
	const appdata = `C:\Users\anna\AppData\Local\Tool`
	setup := func() *MemFS {
		fs := newRig(t).fs
		fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 1 << 40, Total: 1 << 40}
		fs.Volumes['E'] = &Volume{FS: "exFAT", Free: 1 << 40, Total: 1 << 40}
		for _, p := range []string{`C:\Program Files\App`, `C:\Work`, `D:\Data`, `E:\Stick`, appdata, docs + `\PowerShell`, fs0StartF, `C:\Windows\System32`} {
			fs.Mkdir(p)
		}
		fs.KnownF[knownProfile], fs.KnownF[knownLocalData] = `C:\Users\anna`, `C:\Users\anna\AppData\Local`
		fs.ReadOnly = append(fs.ReadOnly, `C:\Windows`)
		return fs
	}
	for _, c := range []struct {
		folder, name string
		want         Result
		folderWant   Result // the same as New folder
	}{
		{`C:\Program Files\App`, "app.dll", OK, OK},
		{`C:\Program Files\App`, "a.txt", OK, OK},
		{`D:\`, "a.txt", OK, OK},
		{`D:\Data`, "app.exe.config", OK, OK},
		{appdata, "a.txt", OK, OK},
		{KnownDesktop, "x.lnk", OK, OK},
		{KnownDesktop, "driver.sys", OK, OK},
		// Windows' own answer, as the user
		{`C:\Windows\System32`, "a.txt", Denied, Denied},
		{`D:\None`, "a.txt", NotFound, NotFound},
		// what protects stays, for both, also by the absolute path
		{docs + `\PowerShell`, "profile.ps1", UploadPlace, UploadPlace},
		{KnownDocuments + `\PowerShell`, "a.txt", UploadPlace, UploadPlace},
		{`C:\Work`, "PowerShell", OK, OK},
		{fs0StartF, "a.lnk", StartupFolder, StartupFolder},
		{`E:\Stick`, "a.txt", NoMotW, NoMotW},
		{`\\host\share`, "a.txt", Fields, Fields},
	} {
		fs := setup()
		h := &helperState{fs: fs}
		if r := h.openUp(c.folder, c.name, 10, 0, false); r != c.want {
			t.Errorf("%s + %s: %v, want %v", c.folder, c.name, r, c.want)
		} else if r == OK {
			f := fs.files[strings.ToLower(below(c.folder, c.name)+PartSuffix)]
			if f == nil && c.folder[1] == ':' || f != nil && string(f.streams["Zone.Identifier"]) != MotW {
				t.Errorf("%s + %s: without the mark that it came from the internet", c.folder, c.name)
			}
		}
		h.closeUp(true)
		r := h.mkdir(c.folder, c.name, "")
		if r != c.folderWant {
			t.Errorf("New folder %s + %s: %v, want %v", c.folder, c.name, r, c.folderWant)
		}
	}
}

// A drive's root already ends in the backslash: as the place of a file, of a folder, and as
// the base of a copy of a whole folder.
func TestADrivesRootIsAPlace(t *testing.T) {
	fs := newRig(t).fs
	fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 1 << 40, Total: 1 << 40}
	fs.Mkdir(`D:\`)
	h := &helperState{fs: fs}
	check := func(tr Transfer) error {
		tr.Device, tr.ID = "d", 1
		return tr.Check("d", 0, [16]byte{})
	}
	for _, tr := range []Transfer{
		{Dir: MakeFolder, Folder: `D:\`, Name: "Invoices", Base: 3},
		{Dir: MakeFolder, Folder: `D:\Invoices`, Name: "2026", Base: 3},
		{Dir: Up, Folder: `D:\Invoices\2026`, Name: "a.dll", Size: 1, Cap: 1, Base: 3},
		{Dir: Up, Folder: `D:\Invoices\2026`, Name: "b.txt", Size: 1, Cap: 1, Base: 11},
	} {
		err := check(tr)
		if err != nil {
			t.Fatalf("%s, base %d: %v", tr.Folder, tr.Base, err)
		}
		r := OK
		if base := tr.Folder[:tr.Base]; tr.Dir == MakeFolder {
			r = h.mkdir(tr.Folder, tr.Name, base)
		} else {
			r = h.openUpIn(tr.Folder, tr.Name, 1, 0, false, base)
			h.closeUp(false)
		}
		if r != OK || tr.Dir == MakeFolder && !fs.Has(below(tr.Folder, tr.Name)) {
			t.Fatalf("%s + %s: %v", tr.Folder, tr.Name, r)
		}
	}
	for _, b := range []uint16{1, 2, 5} { // no whole folder of the path
		if check(Transfer{Dir: Up, Folder: `D:\Invoices`, Name: "a", Size: 1, Cap: 1, Base: b}) == nil {
			t.Errorf("base %d is taken", b)
		}
	}
}

// Rename and delete go by the same table; a folder that means something to Windows does not
// go, wherever it is reached from.
func TestActionsOutsideTheThreeFolders(t *testing.T) {
	const home, roaming = `C:\Users\anna`, `C:\Users\anna\AppData\Roaming`
	for _, c := range []struct {
		p       string
		managed Result
	}{
		{`C:\Work\old.dll`, OK}, {`C:\Work\Empty`, OK}, {roaming + `\Tool`, OK},
		{home, StartupFolder}, {roaming, StartupFolder}, {home + `\AppData\Local`, UploadPlace}, {home + `\Downloads`, UploadPlace}, {docs + `\PowerShell`, UploadPlace},
		{roaming + `\Microsoft`, StartupFolder}, {fs0StartF + `\a.lnk`, StartupFolder},
	} {
		for _, dir := range []byte{Rename, Delete} {
			fs := newRig(t).fs
			fs.KnownF[knownProfile], fs.KnownF[knownRoamingData], fs.KnownF[knownLocalData] = home, roaming, home+`\AppData\Local`
			fs.Mkdir(home + `\AppData\Local`)
			for _, d := range []string{`C:\Work\Empty`, roaming + `\Tool`, docs + `\PowerShell`, fs0StartF, home + `\Downloads`} {
				fs.Mkdir(d)
			}
			fs.Put(`C:\Work\old.dll`, []byte("x"))
			fs.Put(fs0StartF+`\a.lnk`, []byte("x"))
			tr := fs.Signed(Transfer{Dir: dir, Folder: parentOf(c.p), Name: lastPart(c.p)}, c.p)
			if dir == Rename {
				tr.NewName = "new.sys"
			}
			if r := act(fs, tr); r != c.managed {
				t.Errorf("direction %d, %s: %v, want %v", dir, c.p, r, c.managed)
			} else if (r == OK) == onDisk(fs, c.p) {
				t.Errorf("direction %d, %s: %v, and there: %v", dir, c.p, r, onDisk(fs, c.p))
			}
		}
	}
}

// The wait for a commit goes by the size of ITS file (a stuck helper must not hold a small
// one for the two hours the largest may take), and is longer than the service's own.
func TestTheWaitForACommitGoesByItsFile(t *testing.T) {
	_, priv := testKey()
	c, s := &Client{}, &Service{}
	for _, size := range []uint64{0, 1 << 10, 1 << 30, MaxCap} {
		got := c.waitFor(TCommit, Commit{ID: 1, Size: size}.Sign(priv))
		if own := s.finishWait(size); got <= own || got > own+time.Minute {
			t.Errorf("%d bytes: the worker waits %v, the service %v", size, got, own)
		}
	}
	if got := c.waitFor(TCommit, []byte("nonsense")); got < s.finishWait(MaxCap) {
		t.Errorf("a commit nobody can read: %v", got)
	}
}
