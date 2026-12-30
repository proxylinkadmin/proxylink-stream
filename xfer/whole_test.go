// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"strings"
	"testing"
	"time"
)

func whole(t Transfer) Transfer { t.Flags = FlagWhole; return t }

// fullFS: Invoices with 3 files, 2 folders and a link: 6 items, 60 bytes.
func fullFS(t *testing.T) *MemFS {
	fs := actFS(t)
	fs.Put(inv+`\a.pdf`, make([]byte, 10))
	fs.Put(inv+`\2026\b.dll`, make([]byte, 20))
	fs.Mkdir(inv + `\2026`)
	fs.Mkdir(inv + `\2026\empty`)
	fs.Put(inv+`\2026\empty\hidden.ini`, make([]byte, 30))
	fs.Mkdir(inv + `\link`)
	fs.Tags[strings.ToLower(inv+`\link`)] = reparseTagMountPoint
	fs.Put(inv+`\link\far away.bin`, make([]byte, 1000)) // behind the link: never counted
	return fs
}

func TestAFullFolderGoesToTheBinWhole(t *testing.T) {
	fs := fullFS(t)
	if r := act(fs, ask(fs, Delete, inv)); r != FolderNotEmpty || fs.Act.Asked != 0 || !onDisk(fs, inv+`\a.pdf`) {
		t.Fatalf("without the person's yes: %v, the shell was asked %d times", r, fs.Act.Asked)
	}
	if r := act(fs, permanent(ask(fs, Delete, inv))); r != strict(Fields, FolderNotEmpty) || !onDisk(fs, inv+`\a.pdf`) {
		t.Fatalf("for good: %v", r)
	}
	r := act(fs, whole(ask(fs, Delete, inv)))
	if want := strict(Fields, OK); r != want || fs.Has(inv) == (want == OK) {
		t.Fatalf("%v, still there: %v; want %v", r, fs.Has(inv), want)
	}
	if supportRules {
		if fs.Act.Asked != 0 {
			t.Fatal("the support program asked the shell")
		}
		return
	}
	if fs.Act.Asked != 1 || !onDisk(fs, `C:\$Recycle.Bin\`+MemSID+`\$RABCDEF\2026\b.dll`) {
		t.Fatalf("it is not in the bin whole: %v", fs.Paths())
	}
}

func TestWhatIsInAFullFolderIsCounted(t *testing.T) {
	fs := fullFS(t)
	d, err := fs.OpenAct(docs, true)
	if err != nil {
		t.Fatal(err)
	}
	a := &actor{t: Transfer{Name: "Invoices"}, began: time.Now()}
	if s, r := a.sum(d, time.Now().Add(time.Second)); r != OK || s != (treeSum{6, 60}) {
		t.Fatalf("%v %+v, want 6 items and 60 bytes", r, s)
	}
	if _, r := a.sum(d, time.Now()); r != FolderNotEmpty {
		t.Fatalf("no time left: %v", r)
	}
}

// No time for every file: it says so, and the folder's own old word is not taken for a size.
func TestReadAgainSaysWhetherItReadAll(t *testing.T) {
	fs := fullFS(t)
	d, err := fs.OpenDir(inv)
	if err != nil {
		t.Fatal(err)
	}
	es, _, _ := d.List(MaxEntries)
	if n, all := ReadAgain(d, es, time.Minute); n != 1 || !all {
		t.Errorf("%d read, all: %v", n, all)
	}
	if n, all := ReadAgain(d, es, 0); n != 0 || all {
		t.Errorf("no time: %d read, all: %v", n, all)
	}
	for i := range es {
		es[i].ID = ""
	}
	if n, all := ReadAgain(d, es, time.Minute); n != 0 || all {
		t.Errorf("without ids: %d read, all: %v", n, all)
	}
}

// Everything that ends before the shell is asked: nothing is done.
func TestWhenAFullFolderIsLeftAlone(t *testing.T) {
	if supportRules {
		t.Skip("the support program refuses every one of them")
	}
	low := func(p string) string { return strings.ToLower(p) }
	limit := func(mb uint64) func(string) BinState {
		return func(string) BinState {
			return BinState{Root: `C:\`, Fixed: true, HasMax: true, MaxMB: mb, Total: 1 << 40}
		}
	}
	for _, c := range []struct {
		what string
		set  func(*MemFS)
		want Result
	}{
		{"together as large as the limit, no file alone is", func(fs *MemFS) {
			fs.Act.Bins = limit(1)
			fs.Put(inv+`\x.bin`, make([]byte, 1<<19))
			fs.Put(inv+`\2026\y.bin`, make([]byte, 1<<19-60))
		}, TooBigForBin},
		{"a file whose folder has an old, smaller size of it", func(fs *MemFS) {
			fs.Act.Bins = limit(1)
			fs.Stale(inv+`\a.pdf`, make([]byte, 1<<20))
		}, TooBigForBin},
		{"a file whose own size nobody can read", func(fs *MemFS) {
			fs.Act.Unread = map[string]bool{low(inv + `\2026\b.dll`): true}
		}, FolderNotEmpty},
		{"no bin", func(fs *MemFS) {
			fs.Act.Bins = func(string) BinState { return BinState{Root: `C:\`, Fixed: true, Off: true} }
		}, NoRecycleBin},
		{"a file of a sync engine deep in it", func(fs *MemFS) { fs.Tags[low(inv+`\2026\b.dll`)] = 0x9000001A }, FolderNotEmpty},
		{"a folder of a sync engine in it", func(fs *MemFS) { fs.Tags[low(inv+`\2026`)] = 0x9000601A }, FolderNotEmpty},
		{"a file whose data is not here", func(fs *MemFS) { fs.Recall[low(inv+`\a.pdf`)] = true }, FolderNotEmpty},
		{"Windows does not show such tags", func(fs *MemFS) { fs.Blind = true }, FolderNotEmpty},
		{"Startup is in it", func(fs *MemFS) { fs.StartF = append(fs.StartF, inv+`\2026`) }, StartupFolder},
		{"Desktop is in it", func(fs *MemFS) { fs.KnownF[KnownDesktop] = inv + `\2026` }, UploadPlace},
	} {
		fs := fullFS(t)
		tr := whole(ask(fs, Delete, inv))
		c.set(fs)
		if r := act(fs, tr); r != c.want || fs.Act.Asked != 0 || !onDisk(fs, inv+`\2026\b.dll`) {
			t.Errorf("%s: %v, want %v; the shell was asked %d times", c.what, r, c.want, fs.Act.Asked)
		}
	}
}

// The shell was stopped or refused: "nothing was done" is said only after a second count.
func TestAFullFolderThatIsStillThereIsCountedAgain(t *testing.T) {
	if supportRules {
		t.Skip("the support program never asks the shell for one")
	}
	for _, c := range []struct {
		what string
		end  CallerEnd
		does func(*MemFS)
		want Result
	}{
		{"Windows asked, all is there", CallerEnd{Gone: true, Asked: true, Killed: true}, func(*MemFS) {}, NoRecycleBin},
		{"a file in it is open", CallerEnd{Gone: true, Code: hrSharingIn}, func(*MemFS) {}, InUse},
		{"Windows says denied", CallerEnd{Gone: true, Code: hrAccessDenied}, func(*MemFS) {}, Denied},
		{"no answer in time, all is there", CallerEnd{Gone: true, Killed: true}, func(*MemFS) {}, HelperFailed},
		{"a file is gone", CallerEnd{Gone: true, Asked: true, Killed: true}, func(fs *MemFS) { fs.Move(inv+`\a.pdf`, `C:\gone.pdf`) }, FolderPartlyDeleted},
		{"a file is gone, and Windows says denied", CallerEnd{Gone: true, Code: hrAccessDenied}, func(fs *MemFS) { fs.Move(inv+`\2026\b.dll`, `C:\gone.dll`) }, FolderPartlyDeleted},
		{"it is cut short", CallerEnd{Gone: true, Asked: true, Killed: true}, func(fs *MemFS) { fs.Put(inv+`\a.pdf`, nil) }, FolderPartlyDeleted},
		{"it cannot be counted now", CallerEnd{Gone: true, Asked: true, Killed: true}, func(fs *MemFS) { fs.Blind = true }, HelperFailed},
		{"destroyed", CallerEnd{Gone: true}, func(fs *MemFS) { fs.Destroy(inv) }, DeletedNotInBin},
		{"the process never ended", CallerEnd{}, func(*MemFS) {}, HelperFailed},
	} {
		fs := fullFS(t)
		tr := whole(ask(fs, Delete, inv))
		shell(fs, func(string) CallerEnd { c.does(fs); return c.end })
		r := act(fs, tr)
		if r != c.want {
			t.Errorf("%s: %v, want %v", c.what, r, c.want)
		}
		if w := ActionWordWhen(Delete, false, r.String()); w != SaysAfter && w != SaysBoth {
			t.Errorf("%s: %v may not be said after the start", c.what, r)
		}
	}
}
