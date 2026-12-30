// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Rename and Delete against a scripted Windows (memact.go).

const (
	docs  = `C:\Users\anna\Documents`
	draft = docs + `\draft.docx`
	inv   = docs + `\Invoices`
)

func actFS(t *testing.T) *MemFS {
	fs := newRig(t).fs
	fs.Put(draft, []byte("the draft"))
	fs.Mkdir(inv)
	return fs
}

// ask: a rename or a delete of p as a page that has just listed it would sign it.
func ask(fs *MemFS, dir byte, p string) Transfer {
	t := Transfer{Device: device, Dir: dir, Name: lastPart(p)}
	for word, root := range fs.KnownF {
		if under(parentOf(p), root) && IsKnownFolder(word) {
			t.Folder = word + parentOf(p)[len(root):]
		}
	}
	return fs.Signed(t, p)
}

func act(fs *MemFS, t Transfer) Result { return Act(fs, t, onC, time.Now()) }

// listing: the listing the service passes on.
func (h *helperState) listing(folder string) (Result, []byte) {
	r, b := h.list(folder)
	return r, b[min(len(b), listHead):]
}

// onC: what a list says of the volume of MemFS's C:.
const onC = uint32('c')

func renamed(t Transfer, to string) Transfer { t.NewName = to; return t }
func permanent(t Transfer) Transfer          { t.Flags = FlagPermanent; return t }
func shell(fs *MemFS, f func(string) CallerEnd) {
	fs.Act.Shell = func(p string, _ time.Duration) CallerEnd { return f(p) }
}

// Every row of the answer table, and the rules around it.
func TestDeleteToTheBin(t *testing.T) {
	gone := func(code uint32) CallerEnd { return CallerEnd{Gone: true, Code: code} }
	still := func(e CallerEnd) func(*MemFS) {
		return func(fs *MemFS) { shell(fs, func(string) CallerEnd { return e }) }
	}
	moves := func(to string, e CallerEnd) func(*MemFS) {
		return func(fs *MemFS) { shell(fs, func(p string) CallerEnd { fs.Move(p, to); return e }) }
	}
	own := `C:\$Recycle.Bin\` + MemSID + `\$RABCDEF.docx`
	bin := func(b BinState) func(*MemFS) {
		return func(fs *MemFS) { fs.Act.Bins = func(string) BinState { return b } }
	}
	for _, c := range []struct {
		what  string
		set   func(*MemFS)
		want  Result
		asked int // how often the shell was called
	}{
		{"it goes to the bin", nil, OK, 1},
		{"in our bin, whatever the code says", moves(own, gone(0x80270022)), OK, 1},
		{"in our bin although a window was seen", func(fs *MemFS) {
			shell(fs, func(p string) CallerEnd { fs.ShellDelete(p); return CallerEnd{Gone: true, Asked: true, Killed: true} })
		}, OK, 1},
		{"in our bin, ended by us, and the bin has no note of it", moves(own, CallerEnd{Gone: true, Killed: true}), HelperFailed, 1},
		{"the same, and the note is empty", func(fs *MemFS) {
			fs.Mkdir(parentOf(own))
			fs.Put(parentOf(own)+`\$IABCDEF.docx`, nil)
			moves(own, CallerEnd{Gone: true, Killed: true})(fs)
		}, HelperFailed, 1},
		{"in our bin, other capitals of the folder", moves(`C:\$RECYCLE.BIN\`+MemSID+`\$RABCDEF.docx`, gone(0)), OK, 1},
		{"in the bin, but marked for deletion", func(fs *MemFS) {
			shell(fs, func(p string) CallerEnd { fs.Move(p, own); fs.Destroy(own); return gone(0) })
		}, DeletedNotInBin, 1},
		{"destroyed, and Windows says all is well", func(fs *MemFS) {
			shell(fs, func(p string) CallerEnd { fs.Destroy(p); return gone(0) })
		}, DeletedNotInBin, 1},
		{"still there: a sharing violation", still(gone(hrSharing)), InUse, 1},
		{"still there: no right, or something inside is open", still(gone(hrAccessDenied)), Denied, 1},
		{"still there: the veto", still(gone(hrAbort)), NoRecycleBin, 1},
		{"still there: Windows asked", still(CallerEnd{Gone: true, Asked: true, Killed: true, Code: 1}), NoRecycleBin, 1},
		{"still there: the time ran out", still(CallerEnd{Gone: true, Killed: true, Code: 1}), HelperFailed, 1},
		{"still there: the caller saw another item", still(CallerEnd{Gone: true, Code: notReached}), HelperFailed, 1},
		{"still there: ended by us, with a code that is only ours", still(CallerEnd{Gone: true, Killed: true, Code: hrAbort}), HelperFailed, 1},
		{"still there, and Windows says all is well", still(gone(0)), HelperFailed, 1},
		{"still there: any other code", still(gone(0x80270022)), HelperFailed, 1},
		{"the second process does not end", still(CallerEnd{Killed: true}), HelperFailed, 1},
		{"it did not end, although the item is in the bin", moves(own, CallerEnd{Killed: true}), HelperFailed, 1},
		{"in SYSTEM's bin", moves(`C:\$Recycle.Bin\S-1-5-18\$RABCDEF.docx`, gone(0)), HelperFailed, 1},
		{"in the bin of a user whose SID begins as ours", moves(`C:\$Recycle.Bin\`+MemSID+`1\$RABCDEF.docx`, gone(0)), HelperFailed, 1},
		{"in another volume's bin", moves(`D:\$Recycle.Bin\`+MemSID+`\$RABCDEF.docx`, gone(0)), HelperFailed, 1},
		{"in the bin's folder, but not as the bin names it", moves(`C:\$Recycle.Bin\`+MemSID+`\draft.docx`, gone(0)), HelperFailed, 1},
		{"below another item of the bin", moves(`C:\$Recycle.Bin\`+MemSID+`\$RX\$RABCDEF.docx`, gone(0)), HelperFailed, 1},
		{"somewhere else", moves(docs+`\other.docx`, gone(0)), HelperFailed, 1},
		{"the handle cannot be asked", func(fs *MemFS) { fs.Act.HandleErr = errors.New("no") }, HelperFailed, 1},

		{"no fixed disk", bin(BinState{Root: `C:\`, Total: 200 << 30}), NoRecycleBin, 0},
		{"switched off", bin(BinState{Root: `C:\`, Fixed: true, Off: true, Total: 200 << 30}), NoRecycleBin, 0},
		{"its state cannot be read", func(fs *MemFS) { fs.Act.BinErr = errors.New("no") }, NoRecycleBin, 0},
		{"no limit to be found", bin(BinState{Root: `C:\`, Fixed: true}), NoRecycleBin, 0},
		{"switched off for the folder it is in", bin(BinState{Root: `C:\`, Fixed: true, Total: 200 << 30, Folders: []BinFolder{{Path: docs, Off: true}}}), NoRecycleBin, 0},
		{"switched off for a folder nobody can find", bin(BinState{Root: `C:\`, Fixed: true, Total: 200 << 30, Folders: []BinFolder{{Off: true}}}), NoRecycleBin, 0},
		{"switched off for another folder", bin(BinState{Root: `C:\`, Fixed: true, Total: 200 << 30, Folders: []BinFolder{{Path: dl, Off: true, HasMax: true}}}), OK, 1},
		{"no room in the bin of the folder it is in", bin(BinState{Root: `C:\`, Fixed: true, Total: 200 << 30, Folders: []BinFolder{{Path: docs, HasMax: true}}}), TooBigForBin, 0},
		{"no volume to be found", bin(BinState{Fixed: true, Total: 200 << 30}), NoRecycleBin, 0},
		{"another program writes it", func(fs *MemFS) { fs.Act.Used = map[string]bool{strings.ToLower(draft): true} }, InUse, 0},
		{"no right", func(fs *MemFS) { fs.ReadOnly = append(fs.ReadOnly, docs) }, Denied, 0},
		{"as SYSTEM", func(fs *MemFS) { fs.Act.SID = "S-1-5-18" }, HelperFailed, 0},
		{"as a service account", func(fs *MemFS) { fs.Act.SID = "S-1-5-20" }, HelperFailed, 0},
	} {
		fs := actFS(t)
		if c.set != nil {
			c.set(fs)
		}
		if r := act(fs, ask(fs, Delete, draft)); r != c.want || fs.Act.Asked != c.asked {
			t.Errorf("%s: %v (the shell asked %d times), want %v (%d)", c.what, r, fs.Act.Asked, c.want, c.asked)
		}
		if ActionWordWhen(Delete, false, c.want.String()) != SaysAfter && ActionWordWhen(Delete, false, c.want.String()) != SaysBoth {
			t.Errorf("%s: the contract does not let the process say %v", c.what, c.want)
		}
		// a word that proves that nothing happened, and the file is where it was
		if ActionOutcome(Delete, false, ByPC, c.want.String()) == OutcomeFailed {
			if b, ok := fs.Get(draft); !ok || string(b) != "the draft" {
				t.Errorf("%s: %v, and the file is not as it was", c.what, c.want)
			}
		}
	}
	// the handles a delete to the bin holds
	fs := actFS(t)
	act(fs, ask(fs, Delete, draft))
	if !fs.Act.Held || len(fs.Act.Uses) != 1 || fs.Act.Uses[0] != UseHold {
		t.Errorf("held %v, uses %v", fs.Act.Held, fs.Act.Uses)
	}
	act(fs, permanent(ask(fs, Delete, inv)))
	if fs.Act.Held || fs.Act.Uses[1] != UseErase {
		t.Error("a permanent delete does not hold the folder, and has delete access")
	}
}

// Rule 9: the size against the limit, before Windows is asked.
func TestTheBinsLimit(t *testing.T) {
	for _, c := range []struct {
		b    BinState
		want uint64
		ok   bool
	}{
		{BinState{HasMax: true, MaxMB: 1}, 1 << 20, true},
		{BinState{HasMax: true, MaxMB: 0, Total: 1 << 40}, 0, true},
		{BinState{HasMax: true, MaxMB: 1 << 60}, 0, false}, // would overflow
		{BinState{Total: 40 << 30}, 4 << 30, true},
		{BinState{Total: 140 << 30}, 9 << 30, true},
		{BinState{Total: 1 << 20}, 0, true}, // cut to whole MB
		{BinState{}, 0, false},
		{BinState{HasMax: true, MaxMB: 9, Folders: []BinFolder{{HasMax: true, MaxMB: 7}, {HasMax: true, MaxMB: 3}, {}}}.At(draft), 3 << 20, true},
		{BinState{HasMax: true, MaxMB: 2, Folders: []BinFolder{{HasMax: true, MaxMB: 1 << 60}}}.At(draft), 2 << 20, true},
		{BinState{Folders: []BinFolder{{HasMax: true, MaxMB: 1}}}.At(draft), 0, false},
	} {
		if got, ok := c.b.Limit(); got != c.want || ok != c.ok {
			t.Errorf("%+v: %d %v", c.b, got, ok)
		}
	}
	for size, want := range map[int]Result{1<<20 - 1: OK, 1 << 20: TooBigForBin, 1<<20 + 1: TooBigForBin} {
		fs := actFS(t)
		fs.Put(draft, make([]byte, size))
		fs.Act.Bins = func(string) BinState { return BinState{Root: `C:\`, Fixed: true, HasMax: true, MaxMB: 1} }
		tr := ask(fs, Delete, draft)
		if r := act(fs, tr); r != want || (fs.Act.Asked != 0) != (want == OK) {
			t.Errorf("%d bytes: %v, asked %d", size, r, fs.Act.Asked)
		}
		if want == OK {
			continue
		}
		// never fall back to it, but a signed permanent has no limit
		if _, there := fs.Get(draft); !there {
			t.Fatal("deleted after too_big_for_bin")
		}
		if r := act(fs, permanent(tr)); r != OK {
			t.Errorf("permanent: %v", r)
		}
	}
	// an empty folder has no size: a limit of 0 does not stop it
	fs := actFS(t)
	fs.Act.Bins = func(string) BinState { return BinState{Root: `C:\`, Fixed: true, HasMax: true} }
	if r := act(fs, ask(fs, Delete, inv)); r != OK || fs.Act.Asked != 1 {
		t.Errorf("an empty folder: %v", r)
	}
}

// Rule 12: the shell gets 15 s, or what is left of the process's own time.
func TestTheShellsTime(t *testing.T) {
	for held, want := range map[time.Duration]time.Duration{0: recycleMax, 12 * time.Second: 11 * time.Second, 25 * time.Second: 0} {
		fs := actFS(t)
		var got time.Duration
		fs.Act.Shell = func(p string, d time.Duration) CallerEnd { got = d; return fs.ShellDelete(p) }
		r := Act(fs, ask(fs, Delete, draft), onC, time.Now().Add(-held))
		if got > want || got < want-500*time.Millisecond || (r == OK) != (want > 0) {
			t.Errorf("after %v: %v, the shell got %v, want %v", held, r, got, want)
		}
	}
}

func TestDeleteAFolder(t *testing.T) {
	for _, perm := range []bool{false, true} {
		for what, fill := range map[string]func(*MemFS){
			"a file in it": func(fs *MemFS) { fs.Put(inv+`\a.txt`, nil) }, "a folder in it": func(fs *MemFS) { fs.Mkdir(inv + `\a`) }, "empty": func(*MemFS) {},
		} {
			fs := actFS(t)
			fill(fs)
			tr := ask(fs, Delete, inv)
			want := FolderNotEmpty
			if perm {
				tr = permanent(tr)
			}
			if what == "empty" {
				want = OK
			}
			if r := act(fs, tr); r != want || fs.Has(inv) != (want != OK) {
				t.Errorf("permanent %v, %s: %v, there: %v", perm, what, r, fs.Has(inv))
			}
			if want != OK && fs.Act.Asked != 0 {
				t.Error("the shell was asked for a full folder")
			}
		}
	}
}

func TestDeleteForGood(t *testing.T) {
	other := func(fs *MemFS) { // another item takes the name as soon as ours is gone
		fs.Act.Lingers = map[string]bool{}
	}
	for _, c := range []struct {
		what string
		set  func(*MemFS)
		want Result
	}{
		{"it is gone", other, OK},
		{"another program still holds it", func(fs *MemFS) { fs.Act.Lingers = map[string]bool{strings.ToLower(draft): true} }, HelperFailed},
		{"no right", func(fs *MemFS) { fs.Act.EraseErr = ErrDenied }, Denied},
		{"any other answer", func(fs *MemFS) { fs.Act.EraseErr = ErrGone }, HelperFailed},
		{"another program writes it", func(fs *MemFS) { fs.Act.Used = map[string]bool{strings.ToLower(draft): true} }, InUse},
		{"as SYSTEM", func(fs *MemFS) { fs.Act.SID = "S-1-5-18" }, HelperFailed},
		{"the bin is off: it is not asked for", func(fs *MemFS) { fs.Act.Bins = func(string) BinState { return BinState{} } }, OK},
	} {
		fs := actFS(t)
		c.set(fs)
		if r := act(fs, permanent(ask(fs, Delete, draft))); r != c.want {
			t.Errorf("%s: %v, want %v", c.what, r, c.want)
		}
		if fs.Act.Asked != 0 {
			t.Errorf("%s: the shell was asked", c.what)
		}
	}
}

// A scanner or an indexer lets go a moment after the delete: looked at again.
func TestDeleteForGoodLooksAgain(t *testing.T) {
	fs := actFS(t)
	fs.Act.Lingers = map[string]bool{strings.ToLower(draft): true}
	timer := time.AfterFunc(400*time.Millisecond, func() { fs.LetGo(draft) })
	defer timer.Stop()
	began := time.Now()
	if r := act(fs, permanent(ask(fs, Delete, draft))); r != OK || time.Since(began) < 400*time.Millisecond {
		t.Errorf("%v after %v", r, time.Since(began))
	}
}

// The path's length is judged before Windows is asked for the bin by that path.
func TestALongPathIsNamedBeforeTheBinIsAsked(t *testing.T) {
	fs := actFS(t)
	long := docs + `\` + strings.Repeat("d", 120) + `\` + strings.Repeat("e", 120)
	fs.Mkdir(long)
	fs.Put(long+`\a.txt`, []byte("x"))
	fs.Act.BinErr = errors.New("Windows takes no such path")
	if r := act(fs, ask(fs, Delete, long+`\a.txt`)); r != PathTooLong {
		t.Errorf("%v", r)
	}
}

// eraseDir: the look after a permanent delete sees what look says.
type eraseDir struct {
	*memDir
	look Look
	fs   string
}

func (d eraseDir) Look(string) (Look, error) { return d.look, nil }
func (d eraseDir) FileSystem() string        { return d.fs }

// "ok" of a permanent delete when the name is there again: only another item's
// id proves it, and a volume without ids proves nothing.
func TestTheNameIsTakenAgain(t *testing.T) {
	for _, c := range []struct {
		fs   string
		low  uint32
		want Result
	}{{"NTFS", 9999, OK}, {"NTFS", 0, HelperFailed}, {"exFAT", 9999, HelperFailed}} {
		fs := actFS(t)
		tr := permanent(ask(fs, Delete, draft))
		if c.low == 0 {
			c.low = uint32(tr.ItemID)
		}
		d, _ := fs.OpenAct(docs, false)
		it, err := d.OpenItem("draft.docx", UseChange, false)
		if err != nil {
			t.Fatal(err)
		}
		a := &actor{fs: fs, t: tr}
		if r := a.erase(eraseDir{d.(*memDir), Look{RealName: "draft.docx", Low: c.low}, c.fs}, it); r != c.want {
			t.Errorf("%s, id %d: %v, want %v", c.fs, c.low, r, c.want)
		}
	}
}

func TestRename(t *testing.T) {
	long := strings.Repeat("n", 240) + ".docx"
	for _, c := range []struct {
		what, from, to string
		set            func(*MemFS)
		want           Result
	}{
		{"a file", draft, "final.docx", nil, OK},
		{"a folder with what is in it", inv, "Invoices 2026", func(fs *MemFS) { fs.Put(inv+`\a.txt`, nil) }, OK},
		{"only the capitals of a file", draft, "Draft.docx", nil, OK},
		{"only the capitals of a folder", inv, "INVOICES", nil, OK},
		{"taken by a file", draft, "final.docx", func(fs *MemFS) { fs.Put(docs+`\Final.docx`, nil) }, Exists},
		{"taken by a folder", draft, "Invoices", nil, Exists},
		{"a folder onto a file", inv, "draft.docx", nil, Exists},
		{"taken by a link", draft, "l.docx", func(fs *MemFS) { fs.Aliases[docs+`\l.docx`] = `C:\Windows\x` }, Exists},
		{"the short name of another file", draft, "LONGNA~1.DOC", func(fs *MemFS) {
			fs.Put(docs+`\long name of it.docx`, nil)
			fs.Aliases[docs+`\LONGNA~1.DOC`] = docs + `\long name of it.docx`
			fs.ShortNames[strings.ToLower(docs+`\LONGNA~1.DOC`)] = true
		}, ExistsUnderAnotherName},
		{"its own short name", draft, "DRAFT~1.DOC", func(fs *MemFS) {
			fs.Aliases[docs+`\DRAFT~1.DOC`] = draft
			fs.ShortNames[strings.ToLower(docs+`\DRAFT~1.DOC`)] = true
		}, Exists},
		{"taken between our look and Windows'", draft, "final.docx", func(fs *MemFS) { fs.Act.RenameErr = ErrExists }, Exists},
		{"no right to rename", draft, "final.docx", func(fs *MemFS) { fs.Act.RenameErr = ErrDenied }, Denied},
		{"any other answer of Windows", draft, "final.docx", func(fs *MemFS) { fs.Act.RenameErr = ErrInUse }, HelperFailed},
		{"another program writes it", draft, "final.docx", func(fs *MemFS) { fs.Act.Used = map[string]bool{strings.ToLower(draft): true} }, InUse},
		{"the handle shows other capitals", draft, "final.docx", func(fs *MemFS) { fs.Act.Renamed = strings.ToUpper }, HelperFailed},
		{"the handle shows another folder", draft, "final.docx", func(fs *MemFS) { fs.Act.Renamed = func(string) string { return dl + `\final.docx` } }, HelperFailed},
		{"the handle cannot be asked", draft, "final.docx", func(fs *MemFS) { fs.Act.HandleErr = ErrDenied }, HelperFailed},
		{"to a name Windows would take and our rules do not", draft, "nul", nil, Fields},
		{"to a refused kind", draft, "x.lnk", nil, strict(Fields, OK)},
		{"too long a file", draft, long, nil, PathTooLong},
		{"too long a folder", inv, strings.Repeat("n", 230), nil, PathTooLong},
		{"as SYSTEM", draft, "final.docx", func(fs *MemFS) { fs.Act.SID = "S-1-5-18" }, HelperFailed},
	} {
		fs := actFS(t)
		if c.set != nil {
			c.set(fs)
		}
		r := act(fs, renamed(ask(fs, Rename, c.from), c.to))
		if r != c.want {
			t.Errorf("%s: %v, want %v", c.what, r, c.want)
		}
		if ActionOutcome(Rename, false, ByPC, r.String()) == OutcomeFailed && fs.Renames != 0 {
			t.Errorf("%s: %v, and something was renamed", c.what, r)
		}
		if r == OK {
			d, _ := fs.OpenAct(docs, false)
			if l, err := d.Look(c.to); err != nil || l.RealName != c.to {
				t.Errorf("%s: ok, and the folder shows %q (%v)", c.what, l.RealName, err)
			}
		}
	}
	fs := actFS(t)
	fs.Put(inv+`\a.txt`, []byte("a"))
	act(fs, renamed(ask(fs, Rename, inv), "New"))
	if b, _ := fs.Get(docs + `\New\a.txt`); string(b) != "a" {
		t.Error("what was in the folder is not in it")
	}
}

// Rule 7, for all three: any difference from what was signed.
func TestTheItemIsTheOneThatWasListed(t *testing.T) {
	kinds := map[string]func(Transfer) Transfer{
		"rename": func(t Transfer) Transfer { t.Dir, t.NewName = Rename, "other.docx"; return t },
		"bin":    func(t Transfer) Transfer { t.Dir = Delete; return t },
		"good":   func(t Transfer) Transfer { t.Dir = Delete; return permanent(t) },
	}
	for kind, mk := range kinds {
		for _, c := range []struct {
			what string
			on   string
			set  func(*MemFS, *Transfer)
			want Result
		}{
			{"another id", draft, func(_ *MemFS, t *Transfer) { t.ItemID++ }, NotAsListed},
			{"another size", draft, func(_ *MemFS, t *Transfer) { t.ItemSize++ }, NotAsListed},
			{"written since", draft, func(_ *MemFS, t *Transfer) { t.ItemWritten++ }, NotAsListed},
			{"no id was signed where there is one", draft, func(_ *MemFS, t *Transfer) { t.ItemID = 0 }, NotAsListed},
			{"other capitals", draft, func(_ *MemFS, t *Transfer) { t.Name = "Draft.docx" }, NotAsListed},
			{"its short name", draft, func(fs *MemFS, t *Transfer) {
				t.Name = "DRAFT~1.DOC"
				fs.Aliases[docs+`\DRAFT~1.DOC`] = draft
				fs.ShortNames[strings.ToLower(docs+`\DRAFT~1.DOC`)] = true
			}, NotAsListed},
			{"replaced by a file of that name", draft, func(fs *MemFS, _ *Transfer) { fs.Put(draft, []byte("the draft")) }, NotAsListed},
			{"it is a folder now", draft, func(fs *MemFS, t *Transfer) { fs.Move(draft, dl+`\d`); fs.Move(inv, draft) }, NotAsListed},
			{"another folder's id", inv, func(_ *MemFS, t *Transfer) { t.ItemID++ }, NotAsListed},
			{"it is gone", draft, func(fs *MemFS, _ *Transfer) { fs.Move(draft, dl+`\d`) }, NotFound},
			{"its folder is gone", draft, func(_ *MemFS, t *Transfer) { t.Folder += `\nowhere` }, NotFound},
			{"a link to a file", draft, func(fs *MemFS, _ *Transfer) { fs.MarkReparse(draft) }, Denied},
			{"a junction", inv, func(fs *MemFS, _ *Transfer) { fs.Tags[strings.ToLower(inv)] = tagJunc }, FolderIsALink},
			{"a OneDrive file is no link", draft, func(fs *MemFS, _ *Transfer) { fs.Tags[strings.ToLower(draft)] = tagOD }, OK},
		} {
			fs := actFS(t)
			tr := mk(ask(fs, Delete, c.on))
			c.set(fs, &tr)
			if r := act(fs, tr); r != c.want {
				t.Errorf("%s, %s: %v, want %v", kind, c.what, r, c.want)
			}
			if c.want != OK && fs.Act.Asked+fs.Renames+len(fs.Act.pending) != 0 {
				t.Errorf("%s, %s: something was done", kind, c.what)
			}
		}
	}
	// a volume without ids: files by size and time, folders never
	fs := actFS(t)
	fs.Volumes['C'].FS = "ReFS"
	tr := ask(fs, Delete, draft)
	if r := act(fs, tr); r != NotAsListed {
		t.Errorf("an id from a volume whose ids we do not take: %v", r)
	}
	tr.ItemID = 0
	if r := act(fs, tr); r != OK {
		t.Errorf("a file on ReFS: %v", r)
	}
	if r := act(fs, ask(fs, Delete, inv)); r != NotAsListed {
		t.Errorf("a folder on ReFS: %v", r)
	}
}

// Protected places, new names and the short names: where, on the RESOLVED paths.
func TestWhereNothingIsRenamedOrDeleted(t *testing.T) {
	short := func(fs *MemFS, alias, real string) {
		fs.Aliases[alias] = real
		fs.ShortNames[strings.ToLower(alias)] = true
	}
	ps := docs + `\WindowsPowerShell`
	// Two folders, new and "new.", with an a.txt in each; the request names
	// the one in "new." by a folder the words allow
	dotted := func(fs *MemFS, folder string) Transfer {
		fs.Put(twin, []byte("the twin's"))
		fs.Put(dotFile, []byte("the signed one"))
		fs.Mkdir(docs + `\new`)
		fs.Mkdir(docs + `\new.`)
		tr := ask(fs, Delete, dotFile)
		tr.Folder = KnownDocuments + `\` + folder
		return tr
	}
	for _, c := range []struct {
		what string
		set  func(fs *MemFS) Transfer
		want Result
	}{
		{"PowerShell's folder by its short name", func(fs *MemFS) Transfer {
			fs.Mkdir(ps)
			short(fs, docs+`\WINDOW~1`, ps)
			tr := ask(fs, Delete, ps)
			tr.Name = "WINDOW~1"
			return tr
		}, NotAsListed},
		{"profile.ps1 through the short name of its folder", func(fs *MemFS) Transfer {
			fs.Mkdir(ps)
			fs.Put(ps+`\profile.ps1`, []byte("x"))
			short(fs, docs+`\WINDOW~1`, ps)
			tr := ask(fs, Delete, ps+`\profile.ps1`)
			tr.Folder = KnownDocuments + `\WINDOW~1`
			return tr
		}, UploadPlace},
		{"the target of a PowerShell folder that is a junction", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\mods`)
			fs.Aliases[ps] = docs + `\mods`
			return ask(fs, Delete, docs+`\mods`)
		}, UploadPlace},
		{"the folder that holds that target", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\a\mods`)
			fs.Aliases[ps] = docs + `\a\mods`
			return ask(fs, Rename, docs+`\a`)
		}, UploadPlace},
		{"Desktop inside Documents", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\Desktop`)
			fs.KnownF[KnownDesktop] = docs + `\Desktop`
			return ask(fs, Delete, docs+`\Desktop`)
		}, UploadPlace},
		{"the folder above such a Desktop", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\OneDrive\Desktop`)
			fs.KnownF[KnownDesktop] = docs + `\OneDrive\Desktop`
			tr := ask(fs, Rename, docs+`\OneDrive`)
			return tr
		}, UploadPlace},
		{"Startup inside Documents", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\s\Startup`)
			fs.StartF = append(fs.StartF, docs+`\s\Startup`)
			return ask(fs, Delete, docs+`\s`)
		}, StartupFolder},
		{"a file in it", func(fs *MemFS) Transfer {
			fs.Put(docs+`\s\Startup\a.txt`, []byte("x"))
			fs.Mkdir(docs + `\s\Startup`)
			fs.StartF = append(fs.StartF, docs+`\s\Startup`)
			return ask(fs, Delete, docs+`\s\Startup\a.txt`)
		}, StartupFolder},
		{"the profile, when Documents is above it", func(fs *MemFS) Transfer {
			fs.Mkdir(docs + `\anna\AppData`)
			fs.KnownF[knownProfile] = docs + `\anna`
			return ask(fs, Delete, docs+`\anna`)
		}, UploadPlace},
		{"to the name of PowerShell's folder, Documents reached through Desktop", func(fs *MemFS) Transfer {
			fs.Aliases[`C:\Users\anna\Desktop\d`] = docs
			tr := ask(fs, Rename, inv)
			tr.Folder = KnownDesktop + `\d`
			return renamed(tr, "WindowsPowerShell")
		}, UploadPlace},
		{"a folder that ends in a dot, by its short name", func(fs *MemFS) Transfer {
			short(fs, docs+`\NEW~1`, docs+`\new.`)
			return dotted(fs, "NEW~1")
		}, NoRecycleBin},
		{"the same through a junction", func(fs *MemFS) Transfer {
			fs.Aliases[docs+`\j`] = docs + `\new.`
			return dotted(fs, "j")
		}, NoRecycleBin},
		{"a junction out of the three folders", func(fs *MemFS) Transfer {
			fs.Mkdir(`C:\Work`)
			fs.Put(`C:\Work\a.txt`, []byte("x"))
			fs.Aliases[docs+`\w`] = `C:\Work`
			return fs.Signed(Transfer{Dir: Delete, Folder: KnownDocuments + `\w`, Name: "a.txt"}, `C:\Work\a.txt`)
		}, strict(UploadPlace, OK)},
	} {
		fs := actFS(t)
		tr := c.set(fs)
		if tr.Dir == Rename && tr.NewName == "" {
			tr.NewName = "other"
		}
		if r := act(fs, tr); r != c.want {
			t.Errorf("%s: %v, want %v", c.what, r, c.want)
		}
		if c.want != OK && fs.Act.Asked+fs.Renames+len(fs.Act.pending) != 0 {
			t.Errorf("%s: something was done", c.what)
		}
	}
}

const twin, dotFile = docs + `\new\a.txt`, docs + `\new.\a.txt`

// A cloud folder nobody has opened on this PC is empty for the file system only.
func TestACloudFolderThatIsNotFilledIsNotEmpty(t *testing.T) {
	for _, perm := range []bool{false, true} {
		fs := actFS(t)
		fs.Act.Unfilled = map[string]bool{strings.ToLower(inv): true}
		tr := ask(fs, Delete, inv)
		if perm {
			tr = permanent(tr)
		}
		if r := act(fs, tr); r != FolderNotEmpty || !fs.Has(inv) || fs.Act.Asked != 0 {
			t.Errorf("permanent %v: %v, there: %v", perm, r, fs.Has(inv))
		}
	}
}

// exFAT and FAT32 have one bin for everybody, without a folder for each user.
func TestTheBinOfADiskWithoutOwners(t *testing.T) {
	const flat = `C:\$Recycle.Bin\$RABCDEF.docx`
	for _, c := range []struct {
		fs, to string
		note   bool
		want   Result
	}{
		{"no-streams", flat, true, OK},
		{"no-streams", flat, false, HelperFailed},
		{"no-streams", `C:\$Recycle.Bin\draft.docx`, true, HelperFailed},
		{"no-streams", `D:\$Recycle.Bin\$RABCDEF.docx`, true, HelperFailed},
		{"no-streams", `C:\$Recycle.Bin\S-1-5-18\$RABCDEF.docx`, true, HelperFailed},
		{"no-streams", `C:\$Recycle.Bin\` + MemSID + `\$RABCDEF.docx`, false, OK},
		{"NTFS", flat, true, HelperFailed},
		{"ReFS", flat, true, HelperFailed},
		{"unknown", flat, true, HelperFailed},
	} {
		fs := actFS(t)
		fs.Volumes['C'].FS = c.fs
		shell(fs, func(p string) CallerEnd {
			fs.Mkdir(parentOf(c.to))
			if c.note {
				fs.Put(parentOf(c.to)+`\$IABCDEF.docx`, []byte("where it was"))
			}
			fs.Move(p, c.to)
			return CallerEnd{Gone: true}
		})
		tr := ask(fs, Delete, draft)
		if c.fs != "NTFS" {
			tr.ItemID = 0
		}
		if r := act(fs, tr); r != c.want {
			t.Errorf("%s, %s, note %v: %v, want %v", c.fs, c.to, c.note, r, c.want)
		}
	}
}

// The path the shell gets as text must be the item, or nothing is asked.
func TestTheShellGetsTheSignedItem(t *testing.T) {
	for p, want := range map[string]bool{draft: true, docs + `\.a b\x..y.txt`: true, dotFile: false, docs + `\a.txt.`: false, docs + `\a.txt `: false,
		docs + `\b \a.txt`: false, docs + `\nul`: false, docs + `\com1.x\a.txt`: false, docs + `\\a.txt`: false, docs + `\a:b`: false, `C:\`: false, `\\host\s\a.txt`: false} {
		if readAsWritten(p) != want {
			t.Errorf("%q: %v", p, !want)
		}
	}
	// for good it works there, by the handle: only the signed one goes
	fs := actFS(t)
	fs.Put(twin, []byte("the twin's"))
	fs.Put(dotFile, []byte("the signed one"))
	fs.Mkdir(docs + `\new.`)
	fs.Aliases[docs+`\NEW~1`] = docs + `\new.`
	fs.ShortNames[strings.ToLower(docs+`\NEW~1`)] = true
	tr := permanent(ask(fs, Delete, dotFile))
	tr.Folder = KnownDocuments + `\NEW~1`
	if r := act(fs, tr); r != OK {
		t.Errorf("for good: %v", r)
	}
	_, twinThere := fs.Get(twin)
	if _, there := fs.Get(dotFile); there || !twinThere {
		t.Errorf("the signed one is there: %v, its twin: %v", there, twinThere)
	}
	// the second lock by itself: the caller reads "new." as "new", finds another item
	// than the mark names, and does not call the shell
	fs.Put(dotFile, []byte("again"))
	d, err := fs.OpenAct(docs+`\new.`, true)
	if err != nil {
		t.Fatal(err)
	}
	it, err := d.OpenItem("a.txt", UseHold, false)
	if err != nil {
		t.Fatal(err)
	}
	i, _ := it.Info()
	if e := fs.Recycle(dotFile, i.Mark(), time.Second); e.Code != notReached || fs.Act.Asked != 0 {
		t.Errorf("%+v, the shell asked %d times", e, fs.Act.Asked)
	}
	// another program swaps the item after our check: neither goes
	fs = actFS(t)
	fs.Act.BeforeShell = func() { fs.Move(draft, docs+`\away.docx`); fs.Put(draft, []byte("the draft")) }
	if r := act(fs, ask(fs, Delete, draft)); r != HelperFailed || fs.Act.Asked != 0 {
		t.Errorf("swapped: %v, the shell asked %d times", r, fs.Act.Asked)
	}
	for _, p := range []string{draft, docs + `\away.docx`} {
		if _, there := fs.Get(p); !there {
			t.Errorf("%s is gone", p)
		}
	}
	// the same id on another volume is another item
	a, b := ItemInfo{Volume: 1, Low: 7}, ItemInfo{Volume: 2, Low: 7}
	if a.Mark() == b.Mark() || a.Mark() != (ItemInfo{Volume: 1, Low: 7, Size: 9}).Mark() {
		t.Errorf("%s, %s", a.Mark(), b.Mark())
	}
}

func TestActionRequestRoundTrip(t *testing.T) {
	want := aFile(Rename)
	got, listed, ok := parseActRequest(actRequest(want, 0xA1B2C3D4))
	want.Device, want.Link, want.Session, want.ID = "", 0, [16]byte{}, 0
	if !ok || got != want || listed != 0xA1B2C3D4 {
		t.Fatalf("%+v %x", got, listed)
	}
	for _, p := range [][]byte{nil, {1, 2, 3}, append(actRequest(want, 1), 0)} {
		if _, _, ok := parseActRequest(p); ok {
			t.Errorf("%d bytes taken", len(p))
		}
	}
	// a broken request does nothing and proves nothing
	var in, out bytes.Buffer
	writePipe(&in, HAct, []byte{0, 0, 0, 7, 1})
	fs := actFS(t)
	if err := ServeAction(&in, &out, fs); err != nil {
		t.Fatal(err)
	}
	if typ, p, _ := readPipe(&out, 5); typ != TAnswer || !bytes.Equal(p, []byte{0, 0, 0, 7, byte(HelperFailed)}) {
		t.Errorf("%c %v", typ, p)
	}
}

// ---- the whole path: worker, pipe, service, process --------------------------

func actRig(t *testing.T) (*rig, chan pcFrame) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	rg.fs.Mkdir(inv)
	return rg, rg.hostile()
}

func (rg *rig) action(id uint64, tr Transfer) []byte {
	tr.Device, tr.Link, tr.Session, tr.ID = device, rg.link, rg.sid, id
	return tr.Sign(rg.gpriv)
}

func TestActionsThroughEveryLeg(t *testing.T) {
	rg, ch := actRig(t)
	send := func(id uint64, tr Transfer, want Result) {
		t.Helper()
		wire := rg.action(id, tr)
		rg.srvConn.Write(FTransfer, wire)
		if f := expectEnd(t, ch, want); binary.BigEndian.Uint64(f.p) != id {
			t.Error("the end names another transfer")
		}
	}
	send(1, renamed(ask(rg.fs, Rename, draft), "final.docx"), OK)
	send(2, ask(rg.fs, Delete, docs+`\final.docx`), OK)
	send(2, ask(rg.fs, Delete, inv), Replayed)
	send(3, permanent(ask(rg.fs, Delete, inv)), OK)
	if rg.fs.Has(inv) || rg.svc.Counts.Started != 0 || rg.actorEnds.Load() != 3 {
		t.Errorf("Invoices there: %v, transfers started %d, processes ended %d", rg.fs.Has(inv), rg.svc.Counts.Started, rg.actorEnds.Load())
	}
	if _, ok := rg.fs.Get(`C:\$Recycle.Bin\` + MemSID + `\$RABCDEF`); !ok {
		t.Error("the file is not in the bin")
	}
	// neither gate takes an action for a download (it once would have been ok
	// for an empty file), and the service takes one only beside its queue
	rg.fs.Put(docs+`\empty.txt`, nil)
	if r, _ := rg.svc.Handle(TTransfer, rg.action(4, ask(rg.fs, Delete, docs+`\empty.txt`))); r != BadFrame {
		t.Errorf("a delete in the queue: %v", r)
	}
	if r, _ := rg.svc.Handle(TAct, withHeld(time.Now(), rg.tr(5, Down, "x", 1).Sign(rg.gpriv))); r != BadFrame {
		t.Errorf("a download beside the queue: %v", r)
	}
	if r, _ := rg.svc.Handle(TAct, []byte{1}); r != BadFrame {
		t.Errorf("a short one: %v", r)
	}
}

// A delete that takes long, with a download running: the download goes on, a
// second action and an upload find the slot taken, a list is answered; then the
// grant runs out, and the end is the process's own word.
func TestASlowDeleteHoldsUpNothing(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	big := randBytes(1 << 20)
	rg.fs.Put(dl+`\big.bin`, big)
	started, release := make(chan bool, 1), make(chan bool)
	rg.fs.Act.Shell = func(p string, _ time.Duration) CallerEnd {
		started <- true
		<-release
		return rg.fs.ShellDelete(p)
	}
	ch := rg.hostile()
	rg.srvConn.Write(FTransfer, rg.action(1, ask(rg.fs, Delete, draft)))
	<-started
	rg.srvConn.Write(FRate, binary.BigEndian.AppendUint32(nil, 400_000_000))
	rg.srvConn.Write(FTransfer, rg.tr(2, Down, "big.bin", uint64(len(big))).Sign(rg.gpriv))
	if f := expectEnd(t, ch, OK); binary.BigEndian.Uint64(f.p) != 2 {
		t.Fatal("not the download's end")
	}
	rg.srvConn.Write(FTransfer, rg.tr(3, Up, "a.txt", 1).Sign(rg.gpriv))
	expectEnd(t, ch, Busy)
	rg.srvConn.Write(FTransfer, makeFolder(rg, 4, "a").Sign(rg.gpriv))
	expectEnd(t, ch, Busy)
	// the service by itself keeps the slot too
	if r, _ := rg.svc.Handle(TMkdir, withHeld(time.Now(), makeFolder(rg, 5, "a").Sign(rg.gpriv))); r != Busy {
		t.Errorf("the service: %v", r)
	}
	rg.setLive(false)
	rg.setDesk("Winlogon")
	time.Sleep(300 * time.Millisecond) // watchDesktop looks every 100 ms
	close(release)
	if f := expectEnd(t, ch, OK); binary.BigEndian.Uint64(f.p) != 1 {
		t.Fatal("not the delete's end")
	}
	rg.setLive(true)
	rg.setDesk("Default")
	rg.srvConn.Write(FTransfer, makeFolder(rg, 6, "b").Sign(rg.gpriv)) // the slot is free again
	expectEnd(t, ch, OK)
}

// The session ends during a delete: nothing waits for it, and it is not ended.
func TestTheSessionEndsDuringADelete(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	started, release := make(chan bool, 1), make(chan bool)
	rg.fs.Act.Shell = func(p string, _ time.Duration) CallerEnd {
		started <- true
		<-release
		return rg.fs.ShellDelete(p)
	}
	ch := rg.hostile()
	rg.srvConn.Write(FTransfer, rg.action(1, ask(rg.fs, Delete, draft)))
	<-started
	began := time.Now()
	rg.worker.Stop()
	<-rg.wdone
	rg.svc.End(true)
	if d := time.Since(began); d > 2*time.Second {
		t.Errorf("the end took %v", d)
	}
	for range ch {
	}
	if rg.actorEnds.Load() != 0 {
		t.Error("the session's end ended the delete")
	}
	if r, _ := rg.svc.Handle(TMkdir, withHeld(time.Now(), makeFolder(rg, 2, "a").Sign(rg.gpriv))); r != Busy {
		t.Errorf("another action beside it: %v", r)
	}
	close(release)
	for i := 0; rg.actorEnds.Load() == 0; i++ {
		if i > 200 {
			t.Fatal("the delete did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, there := rg.fs.Get(draft); there {
		t.Error("the delete was not done")
	}
}

// A worker that sends renames and deletes and reads no answer costs the
// service a few of them, not one goroutine each.
func TestActionsNobodyReadsTheAnswersOf(t *testing.T) {
	rg := newRig(t)
	s := &Service{GrantPub: rg.gpub, Device: device, View: rg.view}
	r, in := io.Pipe()
	out, w := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- s.Serve(r, w) }()
	var took atomic.Int32
	go func() {
		for i := 0; i < 200; i++ {
			if writePipe(in, TAct, []byte{0, 0, 0, byte(i), 1}) != nil {
				return
			}
			took.Add(1)
		}
	}()
	before := int32(-1)
	for n := took.Load(); n != before || n == 0; n = took.Load() { // until it takes no more
		before = n
		time.Sleep(100 * time.Millisecond)
	}
	if before > maxActs+2 {
		t.Errorf("%d taken with no answer read", before)
	}
	go func() { // somebody reads: all are answered
		for i := 0; i < 200; i++ {
			if typ, _, err := readPipe(out, MaxPipe); err != nil || typ != TAnswer {
				t.Errorf("answer %d: %c %v", i, typ, err)
			}
		}
		in.Close()
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Error("it does not end")
	}
	if n := took.Load(); n != 200 {
		t.Errorf("%d of 200 taken", n)
	}
}

// What the service makes of the process's answer.
func TestTheServiceBelievesOnlyWhatTheProcessMaySay(t *testing.T) {
	answer := func(b func(id []byte) []byte) func(io.Reader, io.Writer) {
		return func(r io.Reader, w io.Writer) {
			_, p, err := readPipe(r, MaxPipe)
			if err == nil {
				w.Write(b(p[:4]))
			}
		}
	}
	says := func(b ...byte) func([]byte) []byte {
		return func(id []byte) []byte {
			var out bytes.Buffer
			writePipe(&out, TAnswer, append(append([]byte{}, id...), b...))
			return out.Bytes()
		}
	}
	for what, c := range map[string]struct {
		fn   func(io.Reader, io.Writer)
		want Result
	}{
		"ok":                           {answer(says(byte(OK))), OK},
		"gone and not in the bin":      {answer(says(byte(DeletedNotInBin))), DeletedNotInBin},
		"in use":                       {answer(says(byte(InUse))), InUse},
		"a word of the gate":           {answer(says(byte(Expired))), HelperFailed},
		"replayed":                     {answer(says(byte(Replayed))), HelperFailed},
		"busy":                         {answer(says(byte(Busy))), HelperFailed},
		"a word that is no action's":   {answer(says(byte(DiskFull))), HelperFailed},
		"no result at all":             {answer(says(250)), HelperFailed},
		"more than a word":             {answer(says(byte(OK), 1)), HelperFailed},
		"nothing":                      {answer(says()), HelperFailed},
		"another request's":            {answer(func([]byte) []byte { return says(byte(OK))([]byte{1, 2, 3, 4}) }), HelperFailed},
		"another kind of frame":        {answer(func(id []byte) []byte { return append([]byte{'b', 0, 0, 0, 5}, append(id, 0)...) }), HelperFailed},
		"it ends":                      {func(io.Reader, io.Writer) {}, HelperFailed},
		"it reads and never answers":   {func(r io.Reader, _ io.Writer) { io.Copy(io.Discard, r) }, HelperFailed},
		"it neither reads nor answers": {func(io.Reader, io.Writer) { time.Sleep(time.Second) }, HelperFailed},
	} {
		rg := newRig(t)
		rg.fs.Put(draft, []byte("the draft"))
		rg.actorFn = c.fn
		s := &Service{GrantPub: rg.gpub, Device: device, View: rg.view, StartActor: rg.startActor, actionMax: 200 * time.Millisecond}
		if r, _ := s.Handle(TAct, withHeld(time.Now(), rg.action(1, ask(rg.fs, Delete, draft)))); r != c.want {
			t.Errorf("%s: %v, want %v", what, r, c.want)
		}
		if n := rg.actorEnds.Load(); n != 1 {
			t.Errorf("%s: the process was ended %d times", what, n)
		}
	}
}

// Whom the process runs as, and what a start that fails says.
func TestTheProcessIsTheSessionsUsers(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	user, startErr := "S-1-5-21-7", error(nil)
	starts := 0
	s := &Service{GrantPub: rg.gpub, Device: device, View: rg.view, User: func() (string, error) { return user, nil },
		StartActor: func(u string) (io.ReadCloser, io.WriteCloser, func(), error) {
			starts++
			if startErr != nil {
				return nil, nil, nil, startErr
			}
			return rg.startActor(u)
		}}
	id := uint64(0)
	do := func(want Result, wantStarts int) {
		t.Helper()
		id++
		if r, _ := s.Handle(TAct, withHeld(time.Now(), rg.action(id, ask(rg.fs, Delete, draft)))); r != want || starts != wantStarts {
			t.Errorf("%v after %d starts, want %v after %d", r, starts, want, wantStarts)
		}
		if r := s.slotIsFree(); !r {
			t.Error("the slot stays taken")
		}
	}
	do(OK, 1)
	if u := rg.actorUser.Load(); u != user {
		t.Errorf("started for %v", u)
	}
	rg.fs.Put(draft, []byte("the draft"))
	user = "S-1-5-21-8"
	do(SessionEnded, 1) // another user at the console
	user = ""
	do(NoUser, 1)
	user = "S-1-5-21-7"
	startErr = ErrOtherUser // the change came between the look and the start
	do(SessionEnded, 2)
	startErr = ErrNoUser
	do(NoUser, 3)
	startErr = errors.New("no process")
	do(HelperFailed, 4)
	s.StartActor = nil
	do(HelperFailed, 4)
}

func (s *Service) slotIsFree() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.upTaken }

// The 30 s rule: the time a transfer waited anywhere counts, and a held one is
// not started.
func TestAnActionHeldTooLongIsNotStarted(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	s := &Service{GrantPub: rg.gpub, Device: device, View: rg.view, StartActor: rg.startActor, StartHelper: rg.startHelper}
	old := time.Now().Add(-ActionHoldMax - time.Second)
	if r, _ := s.Handle(TAct, withHeld(old, rg.action(1, ask(rg.fs, Delete, draft)))); r != Busy {
		t.Errorf("a delete: %v", r)
	}
	if r, _ := s.Handle(TMkdir, withHeld(old, makeFolder(rg, 2, "a").Sign(rg.gpriv))); r != Busy {
		t.Errorf("a make-folder: %v", r)
	}
	// it waited in the service's own queue
	if r, _ := s.handle(TMkdir, withHeld(time.Now(), makeFolder(rg, 3, "a").Sign(rg.gpriv)), old, nil); r != Busy {
		t.Errorf("a make-folder that waited in the queue: %v", r)
	}
	if rg.fs.Has(dl+`\a`) || rg.actorEnds.Load() != 0 {
		t.Error("something was started")
	}
	// the helper takes long to start: looked at again right before the request
	s.StartHelper = func() (io.ReadCloser, io.WriteCloser, func(), error) {
		time.Sleep(300 * time.Millisecond)
		return rg.startHelper()
	}
	if r, _ := s.Handle(TMkdir, withHeld(time.Now().Add(-ActionHoldMax+150*time.Millisecond), makeFolder(rg, 4, "a").Sign(rg.gpriv))); r != Busy || rg.fs.Has(dl+`\a`) {
		t.Errorf("held while the helper started: %v", r)
	}
	// so is a rename and a delete, when their process is there (held 29.9 s,
	// 0.4 s to start, and it was done at 30.3 s); the time of the whole counts too
	wrote := make(chan bool, 1)
	rg.actorFn = func(r io.Reader, w io.Writer) {
		if _, _, err := readPipe(r, MaxPipe); err == nil {
			wrote <- true
		}
	}
	s.StartActor = func(u string) (io.ReadCloser, io.WriteCloser, func(), error) {
		time.Sleep(400 * time.Millisecond)
		return rg.startActor(u)
	}
	for i, tr := range []Transfer{ask(rg.fs, Delete, draft), permanent(ask(rg.fs, Delete, draft)), renamed(ask(rg.fs, Rename, draft), "b.docx")} {
		if r, _ := s.Handle(TAct, withHeld(time.Now().Add(-ActionHoldMax+100*time.Millisecond), rg.action(uint64(5+i), tr))); r != Busy {
			t.Errorf("held while the process started: %v", r)
		}
	}
	s.actionMax = 200 * time.Millisecond
	if r, _ := s.Handle(TAct, withHeld(time.Now(), rg.action(8, ask(rg.fs, Delete, draft)))); r != Busy {
		t.Errorf("the process started after the whole time was over: %v", r)
	}
	if n := rg.actorEnds.Load(); n != 4 || len(wrote) != 0 || !s.slotIsFree() {
		t.Errorf("%d processes ended, %d got a request, the slot is free: %v", n, len(wrote), s.slotIsFree())
	}
	// a copy has no such clock
	if heldTooLong(Up, old) != OK || heldTooLong(Down, old) != OK {
		t.Error("a copy was held to it")
	}
	// the numbers add up and do not wrap
	p := withHeld(time.Now().Add(-2*time.Second), []byte{9})
	addHeld(p, 3*time.Second)
	if ms := binary.BigEndian.Uint32(p); ms < 5000 || ms > 5200 || p[4] != 9 {
		t.Errorf("held %d ms", ms)
	}
	if addHeld(p, 1<<62); binary.BigEndian.Uint32(p) != 1<<32-1 {
		t.Error("the time wrapped")
	}
}

// The worker takes a frame off the connection, and its time, while it still works
// on an earlier one.
func TestTheWorkerNotesWhenAFrameCame(t *testing.T) {
	rg := newRig(t)
	frames := make(chan wFrame, 3)
	conn := &chanConn{in: frames, done: make(chan bool)}
	block := make(chan bool)
	svc := &slowSvc{block: block, asked: make(chan []byte, 4)}
	w := &Worker{Conn: conn, Svc: svc, GrantPub: rg.gpub, Device: device, Link: rg.link, Session: rg.sid, Rights: rg.rights}
	go w.Run(context.Background())
	frames <- wFrame{typ: FHello, p: rg.sid[:]}
	frames <- wFrame{typ: FTransfer, p: makeFolder(rg, 1, "a").Sign(rg.gpriv)}
	<-svc.asked
	frames <- wFrame{typ: FTransfer, p: makeFolder(rg, 2, "b").Sign(rg.gpriv)}
	time.Sleep(400 * time.Millisecond)
	close(block)
	p := <-svc.asked
	if ms := binary.BigEndian.Uint32(p); ms < 300 || ms > 3000 {
		t.Errorf("the second was held %d ms, about 400 expected", ms)
	}
	conn.Close()
}

// So also behind more frames than the queue holds: while it is full nobody reads.
func TestTheTimeAFrameCameWithTheQueueFull(t *testing.T) {
	rg := newRig(t)
	const before = frameQueue + 50
	frames := make(chan wFrame, before+3) // what lies in the socket
	conn := &chanConn{in: frames, done: make(chan bool)}
	block := make(chan bool)
	svc := &slowSvc{block: block, asked: make(chan []byte, 4)}
	w := &Worker{Conn: conn, Svc: svc, GrantPub: rg.gpub, Device: device, Link: rg.link, Session: rg.sid, Rights: rg.rights}
	go w.Run(context.Background())
	defer conn.Close()
	frames <- wFrame{typ: FHello, p: rg.sid[:]}
	frames <- wFrame{typ: FTransfer, p: makeFolder(rg, 1, "a").Sign(rg.gpriv)}
	<-svc.asked
	for i := 0; i < before; i++ {
		frames <- wFrame{typ: FRate, p: []byte{0, 0, 1, 0}}
	}
	frames <- wFrame{typ: FTransfer, p: makeFolder(rg, 2, "b").Sign(rg.gpriv)}
	time.Sleep(600 * time.Millisecond)
	close(block)
	if ms := binary.BigEndian.Uint32(<-svc.asked); ms < 500 || ms > 3000 {
		t.Errorf("held %d ms, about 600 expected", ms)
	}
}

// The reader's wait counts for what it reads next, and only until everything that
// lay in the socket has been read.
func TestAFullQueueIsForgotten(t *testing.T) {
	var q queueFull
	at := func(s float64) time.Time { return time.Unix(1000, 0).Add(time.Duration(s * float64(time.Second))) }
	came := func(now, want float64) {
		t.Helper()
		if got := q.came(at(now)); !got.Equal(at(want)) {
			t.Errorf("read at %v: came %v, want %v", now, got.Sub(at(0)), want)
		}
	}
	came(1, 1)
	q.waited(at(1), at(20))
	came(20, 1)
	came(20.5, 1)
	q.waited(at(20.5), at(21)) // full again at once: still what lay there from the start
	came(22.9, 1)
	came(23, 23)
	came(23.1, 23.1)
	q.waited(at(30), at(31))
	came(31, 30)
}

type chanConn struct {
	in   chan wFrame
	done chan bool
}

func (c *chanConn) Write(byte, []byte) error { return nil }
func (c *chanConn) Read() (byte, []byte, error) {
	select {
	case f := <-c.in:
		return f.typ, f.p, nil
	case <-c.done:
		return 0, nil, io.EOF
	}
}
func (c *chanConn) Close() error { defer func() { recover() }(); close(c.done); return nil }

type slowSvc struct {
	block chan bool
	asked chan []byte
}

func (s *slowSvc) Ask(typ byte, p []byte) (Result, []byte) {
	if typ == TMkdir {
		s.asked <- p
		<-s.block
	}
	return OK, nil
}

// The pipe breaks during a delete: not known, never busy (which the page would
// take for "not started").
func TestAnActionWithoutAnAnswerIsNotKnown(t *testing.T) {
	r, w := io.Pipe()
	cl := NewClient(r, io.Discard)
	got := make(chan Result, 1)
	go func() { r, _ := cl.Ask(TAct, withHeld(time.Now(), []byte("x"))); got <- r }()
	time.Sleep(50 * time.Millisecond)
	w.Close()
	if r := <-got; r != HelperFailed {
		t.Errorf("%v", r)
	}
	if r, _ := cl.Ask(TAct, nil); r != HelperFailed {
		t.Errorf("%v", r)
	}
}

// ---- the list: w, i, the cut, the drives --------------------------------------

func TestTheListCarriesWhatIsSigned(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	rg.fs.Mkdir(inv)
	get := func() map[string]Entry {
		r, b := h.listing(KnownDocuments)
		var out struct{ E []Entry }
		if r != OK || json.Unmarshal(b, &out) != nil {
			t.Fatal(r)
		}
		m := map[string]Entry{}
		for _, e := range out.E {
			m[e.Name] = e
		}
		return m
	}
	es := get()
	f, d := rg.fs.Signed(Transfer{}, draft), rg.fs.Signed(Transfer{}, inv)
	if e := es["draft.docx"]; e.Written != fmt.Sprint(f.ItemWritten) || e.ID != fmt.Sprint(f.ItemID) || e.Size != int64(f.ItemSize) {
		t.Errorf("%+v, signed %+v", e, f)
	}
	if e := es["Invoices"]; e.Written != "" || e.ID != fmt.Sprint(d.ItemID) {
		t.Errorf("%+v, signed %+v", e, d)
	}
	rg.fs.Volumes['C'].FS = "exFAT"
	if es = get(); es["draft.docx"].ID != "" || es["Invoices"].ID != "" || es["draft.docx"].Written == "" {
		t.Errorf("a volume without ids: %+v", es)
	}
}

// The folder's record of a file written through another hard link is old: the list
// says what the file's own handle says, so the page signs what the check finds; and
// what was listed before the change is refused.
func TestTheListReadsTheFileItself(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.Put(draft, []byte("the draft"))
	seen := func() Transfer {
		t.Helper()
		r, b := h.listing(KnownDocuments)
		var out struct{ E []Entry }
		if r != OK || json.Unmarshal(b, &out) != nil {
			t.Fatal(r)
		}
		for _, e := range out.E {
			if e.Name != "draft.docx" {
				continue
			}
			tr := Transfer{Device: device, Dir: Delete, Folder: KnownDocuments, Name: e.Name, Kind: KindFile, ItemSize: uint64(e.Size)}
			fmt.Sscan(e.Written, &tr.ItemWritten)
			fmt.Sscan(e.ID, &tr.ItemID)
			if winTime(e.Modified) != tr.ItemWritten {
				t.Errorf("the time shown is not the time signed: %v", e)
			}
			return tr
		}
		t.Fatal("not listed")
		return Transfer{}
	}
	before := seen()
	rg.fs.Stale(draft, []byte("the draft, and more"))
	if r := act(rg.fs, before); r != NotAsListed {
		t.Errorf("what was listed before the change: %v", r)
	}
	after := seen()
	if after.ItemSize != 19 || after.ItemWritten == before.ItemWritten {
		t.Errorf("listed again: %+v", after)
	}
	if r := act(rg.fs, after); r != OK {
		t.Errorf("listed again and deleted: %v", r)
	}
}

func TestReadAgainLeavesAlone(t *testing.T) {
	fs := actFS(t)
	d, err := fs.OpenDir(docs)
	if err != nil {
		t.Fatal(err)
	}
	fs.Stale(draft, []byte("longer than it was"))
	read := func(change func(*Entry), most time.Duration) (int, bool) {
		es, _, _ := d.List(MaxEntries)
		for i := range es {
			if es[i].Name == "draft.docx" {
				change(&es[i])
				n, _ := ReadAgain(d, es, most)
				return n, es[i].Size != int64(len("the draft"))
			}
		}
		t.Fatal("not listed")
		return 0, false
	}
	for what, c := range map[string]struct {
		change func(*Entry)
		most   time.Duration
		read   int
		new    bool
	}{
		"a file":                      {func(*Entry) {}, time.Minute, 1, true},
		"another item has its name":   {func(e *Entry) { e.ID = "77" }, time.Minute, 1, false},
		"a volume without ids":        {func(e *Entry) { e.ID = "" }, time.Minute, 0, false},
		"its data is not on the disk": {func(e *Entry) { e.Cloud = true }, time.Minute, 0, false},
		"a link":                      {func(e *Entry) { e.Link = true }, time.Minute, 0, false},
		"no time left":                {func(*Entry) {}, 0, 0, false},
	} {
		if n, fresh := read(c.change, c.most); n != c.read || fresh != c.new {
			t.Errorf("%s: %d read, changed %v", what, n, fresh)
		}
	}
}

func TestALongListIsCutAndCounted(t *testing.T) {
	rg, h := folderRig(t)
	const n = MaxEntries + 7
	for i := 0; i < n; i++ {
		rg.fs.Put(fmt.Sprintf(`%s\%04d%s.txt`, docs, i, strings.Repeat("Ω", 200)), nil)
	}
	r, b := h.listing(KnownDocuments)
	var out struct {
		E    []Entry
		More int
	}
	if r != OK || len(b) > ListBudget || json.Unmarshal(b, &out) != nil {
		t.Fatalf("%v, %d bytes", r, len(b))
	}
	if len(out.E)+out.More != n || len(out.E) < 900 || len(b) < ListBudget-1024 {
		t.Errorf("%d listed, %d more, %d bytes", len(out.E), out.More, len(b))
	}
}

func TestDrives(t *testing.T) {
	rg, h := folderRig(t)
	fs := rg.fs
	fs.Act.DriveList = []Drive{{`C:\`, DriveFixed}, {`D:\`, DriveOptical}, {`E:\`, DriveRemovable}, {`F:\`, DriveFixed}, {`G:\`, DriveRemovable}, {`Z:\`, DriveNetwork}}
	hang := make(chan bool)
	var asked [256]int
	fs.Act.Ask = func(root string) DriveInfo {
		fs.mu.Lock()
		asked[root[0]]++
		fs.mu.Unlock()
		switch root[0] {
		case 'C':
			return DriveInfo{Label: "Win\ndows\u202e " + strings.Repeat("x", 60), Size: 100, Known: true}
		case 'D':
			return DriveInfo{Unavailable: driveEmpty}
		case 'E':
			return DriveInfo{Unavailable: driveLocked}
		case 'F':
			time.Sleep(700 * time.Millisecond) // side by side with G
			return DriveInfo{Size: 5, Free: 4, Known: true}
		case 'G':
			<-hang
		default:
			t.Error("a network drive was asked")
		}
		return DriveInfo{}
	}
	want := `{"e":[{"n":"C:\\","v":"Windows ` + strings.Repeat("x", 24) + `","t":"fixed","s":100,"f":0},{"n":"D:\\","t":"optical","x":"empty"},` +
		`{"n":"E:\\","t":"removable","x":"locked"},{"n":"F:\\","t":"fixed","s":5,"f":4},{"n":"G:\\","t":"removable"},{"n":"Z:\\","t":"network","x":"network"}]}`
	for i := 0; i < 2; i++ {
		began := time.Now()
		r, b := h.listing(KnownDrives)
		if r != OK || string(b) != want {
			t.Errorf("%v %s\nwant %s", r, b, want)
		}
		if d := time.Since(began); d > drivesWait+time.Second {
			t.Errorf("the list took %v", d)
		}
	}
	fs.mu.Lock()
	if asked['G'] != 1 || asked['C'] != 2 {
		t.Errorf("the drive that hangs was asked %d times, C: %d", asked['G'], asked['C'])
	}
	fs.mu.Unlock()
	close(hang)
	// a list word only, through the service too
	if r, _ := h.resolve(KnownDrives); r != nil {
		t.Error("it opened as a folder")
	}
	rg.start()
	if r, _ := rg.svc.Handle(TList, []byte(KnownDrives)); r != OK {
		t.Errorf("the list verb: %v", r)
	}
	if r, _ := rg.svc.Handle(TList, []byte(KnownDrives+`\C`)); r != Fields {
		t.Errorf("below it: %v", r)
	}
}

// in_use on a download of today (word 41).
func TestADownloadOfAnOpenFileIsInUse(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.Put(draft, []byte("x"))
	rg.fs.Act.Used = map[string]bool{strings.ToLower(draft): true}
	if r := h.openDown(KnownDocuments, "draft.docx", 1); r != InUse {
		t.Errorf("%v", r)
	}
}

// ---- the Windows files, by their source ----------------------------------------

func TestTheWindowsHalfDoesOnlyWhatTheRulesSay(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	act, rec := read("act_windows.go"), read("recycle_windows.go")
	for _, bad := range []string{"MoveFileEx", "DeleteFile(", "CreateFile(", "OpenFileById", "REPLACE_IF_EXISTS", "RemoveDirectory", "openByPath("} {
		if strings.Contains(act, bad) {
			t.Errorf("act_windows.go: %s", bad)
		}
	}
	if !strings.Contains(rec, "recycleFlags = 0x00186614") {
		t.Error("the shell's flags are not the ones our tests proved")
	}
	// the text the shell gets: judged by the shell's own answer and by the item it
	// leads to, after everything else and right before the call
	const last = "if at := shellPath(item); !strings.EqualFold(at, args[0]) || !leadsTo(at, args[1]) {\n\t\treturn notReached\n\t}\n\ts.item, s.mark = args[0], args[1]\n\thr := op.Call(winabi.IFileOperation_PerformOperations)"
	if !strings.Contains(rec, last) {
		t.Error("the caller does not look right before the call that the shell means the item")
	}
	// The sink looks once more, first of all in PreDeleteItem, and a swap is never
	// E_ABORT ("nothing was done")
	for _, part := range []string{
		"_PreDeleteItem] = windows.NewCallback(func(this *sink, flags uintptr, what *winabi.Obj) uintptr {\n\t\tnamed := shellPath(what)\n\t\tif !strings.EqualFold(named, this.item) || !leadsTo(this.item, this.mark) {\n\t\t\tthis.swapped = true\n\t\t\treturn winabi.E_ABORT\n",
		"switch {\n\tcase s.swapped:\n\t\treturn notReached",
	} {
		if !strings.Contains(rec, part) {
			t.Errorf("the sink's last look is not as it was: no %q", part)
		}
	}
	// what never needs a file's data says so to Windows; what reads it does not
	fsw := read("fs_windows.go")
	body := func(src, name string) string {
		_, b, ok := strings.Cut(src, "\nfunc "+name+"(")
		if !ok {
			t.Fatalf("no %s", name)
		}
		b, _, _ = strings.Cut(b, "\n}\n")
		return b
	}
	for name, src := range map[string]string{"(d *winDir) attrsOpen": fsw, "(d *winDir) FileID": fsw, "(d *winDir) RemovePart": fsw, "(d *winDir) OpenItem": act, "leadsTo": rec} {
		if b := body(src, name); !strings.Contains(b, "OPEN_NO_RECALL") || !strings.Contains(b, "OPEN_REPARSE_POINT") {
			t.Errorf("%s may make Windows fetch a file, or follows a link", name)
		}
	}
	for _, name := range []string{"(d *winDir) OpenRead", "(d *winDir) OpenPart", "(fs WinFS) walk", "openByPath", "(d *winDir) OpenChild"} {
		if strings.Contains(body(fsw, name), "OPEN_NO_RECALL") {
			t.Errorf("%s reads data or lists a folder: it must be able to fetch", name)
		}
	}
	// the caller's one open by path reads attributes and makes nothing
	if b := body(rec, "leadsTo"); strings.Count(rec, "CreateFile(") != 1 ||
		!strings.Contains(b, "windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING,") {
		t.Error("recycle_windows.go opens more by path than the caller's look")
	}
	// what Windows writes structures into is aligned, never a byte array of the stack
	// (nor what it reads one with a handle in it from, a rename). The link reader's goes
	// through a buffer of Windows' own.
	const reader = "make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)"
	for name, src := range map[string]string{"act_windows.go": act, "fs_windows.go": strings.Replace(fsw, reader, "", 1)} {
		for _, bad := range []string{"var b [", "make([]byte"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s: %s: use aligned", name, bad)
			}
		}
	}
	// (that it only READS the registry is TestNoRegistryWriteAnywhere's, package inject)
}

// The worker by itself: a running action takes the up slot and leaves the
// download's free, and is not an upload that watchDesktop could end.
func TestARunningActionTakesTheUpSlot(t *testing.T) {
	w := &Worker{acting: true}
	for dir, want := range map[byte]Result{Up: Busy, MakeFolder: Busy, Rename: Busy, Delete: Busy, Down: OK} {
		if r := w.slotFree(dir); r != want {
			t.Errorf("direction %d: %v, want %v", dir, r, want)
		}
	}
}

// Two sticks with the same files, one after the other under one letter: the copy on the
// second one passes the comparison of path, name, size and time, and on NTFS of the id
// as well when both were filled the same way (as MemFS has it here). Through the
// whole service, which remembers the volume of each folder it listed.
func TestACopyOnAnotherVolumeIsNotAsListed(t *testing.T) {
	const x = 0x11111111
	for _, fsName := range []string{"exFAT", "FAT32", "NTFS"} {
		rg := newRig(t)
		c := rg.fs.Volumes['C']
		c.FS, c.Serial = fsName, x
		id := func(tr Transfer) Transfer {
			if fsName != "NTFS" {
				tr.ItemID = 0
			}
			return tr
		}
		rg.fs.Put(draft, []byte("the draft"))
		rg.start()
		list := func(folder string) {
			t.Helper()
			if r, b := rg.svc.Handle(TList, []byte(folder)); r != OK || b[0] != '{' {
				t.Fatalf("%v %q", r, b)
			}
		}
		n := uint64(100)
		do := func(tr Transfer) Result {
			n++
			tr.Device, tr.Link, tr.Session, tr.ID = device, rg.link, rg.sid, n
			r, _ := rg.svc.Handle(TAct, append([]byte{0, 0, 0, 0}, tr.Sign(rg.gpriv)...))
			return r
		}
		all := func(what string, want Result) {
			t.Helper()
			for _, how := range []string{"to the bin", "for good", "renamed"} {
				tr := ask(rg.fs, Delete, draft)
				switch how {
				case "for good":
					tr = permanent(tr)
				case "renamed":
					tr = renamed(ask(rg.fs, Rename, draft), "new.docx")
				}
				if r := do(id(tr)); r != want {
					t.Errorf("%s, %s, %s: %v, want %v", fsName, what, how, r, want)
				}
				if want != OK {
					if _, there := rg.fs.Get(draft); !there {
						t.Fatalf("%s, %s, %s: it is gone", fsName, what, how)
					}
				}
				rg.fs.Move(docs+`\new.docx`, docs+`\old `+what+how)
				rg.fs.Move(`C:\$Recycle.Bin\`+MemSID+`\$RABCDEF`, docs+`\old `+what+how)
				rg.fs.Put(draft, []byte("the draft"))
			}
		}
		unknown := NotAsListed // nothing to compare the volume with
		if fsName == "NTFS" {
			unknown = OK // the id is enough
		}
		all("never listed", unknown)
		list(KnownDownloads)
		all("another folder was listed", unknown)
		list(KnownDocuments)
		all("listed", OK)
		c.Serial = 0x22222222
		all("another volume", NotAsListed)
		c.Serial = x
		all("the first one again", OK)
		c.NoSerial = true
		list(KnownDocuments)
		all("a volume without a serial number", unknown)
		c.NoSerial = false
		list(KnownDocuments)
		rand.Read(rg.sid[:])
		all("another session listed it", unknown)
	}
}

// A folder whose list is not here is not an empty one, and the list says so.
func TestAListThatIsNotHereSaysSo(t *testing.T) {
	rg, h := folderRig(t)
	rg.fs.Mkdir(inv)
	k := strings.ToLower(inv)
	for _, away := range []bool{false, true} {
		rg.fs.Act.Unfilled = map[string]bool{k: away}
		r, b := h.listing(KnownDocuments + `\Invoices`)
		want := `{"e":[]}`
		if away {
			want = `{"e":[],"c":true}`
		}
		if r != OK || string(b) != want {
			t.Errorf("%v %s, want %s", r, b, want)
		}
	}
}
