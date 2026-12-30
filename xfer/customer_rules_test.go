// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The rules a PC must keep before it meets a customer: a slow folder does not
// end Files, an empty folder lists as one, AppData is never an upload place
// whatever known folder leads there, a file with a second name is never
// resumed into or read, a commit that comes before the last byte waits for
// it, and a session's files stay with the user who was signed in.

// slowFS: the helper's file system, each folder open taking d first (a
// OneDrive folder being filled in, a file being fetched).
type slowFS struct {
	FS
	d    atomic.Int64
	only string // "" = every open; else only paths that contain it
}

func (s *slowFS) OpenDir(p string) (Dir, error) {
	if s.only == "" || strings.Contains(strings.ToLower(p), strings.ToLower(s.only)) {
		time.Sleep(time.Duration(s.d.Load()))
	}
	return s.FS.OpenDir(p)
}

func (rg *rig) useFS(fs FS) {
	rg.helperFn = func(r io.Reader, w io.Writer) { ServeHelper(r, w, fs) }
}

// A folder that opens slower than a plain request may take (but within the
// slow wait) lists, and spends no helper start.
func TestASlowFolderListsAndSpendsNoStart(t *testing.T) {
	rg := newRig(t)
	rg.fs.Mkdir(dl + `\cloud`)
	rg.fs.Put(dl+`\cloud\big.iso`, []byte("x"))
	sfs := &slowFS{FS: rg.fs, only: `\cloud`}
	sfs.d.Store(int64(600 * time.Millisecond)) // HelperWait is 300 ms, SlowWait 1 s
	rg.useFS(sfs)
	rg.start()
	for seq := uint64(1); seq <= 3; seq++ {
		r, body := rg.list(seq, KnownDownloads+`\cloud`, rg.inputKey)
		if r != OK || !bytes.Contains(body, []byte("big.iso")) {
			t.Fatalf("listing %d: %v %q", seq, r, body)
		}
	}
	if rg.svc.Counts.HelperStarts != 1 || rg.svc.Counts.HelperKilled != 0 {
		t.Fatalf("starts %d, killed %d", rg.svc.Counts.HelperStarts, rg.svc.Counts.HelperKilled)
	}
}

// A folder slower than even the slow wait costs that request, not Files: the
// session lists other folders, and uploads, afterwards, again and again.
func TestATooSlowFolderDoesNotEndFiles(t *testing.T) {
	rg := newRig(t)
	rg.fs.Mkdir(dl + `\cloud`)
	sfs := &slowFS{FS: rg.fs, only: `\cloud`}
	sfs.d.Store(int64(1500 * time.Millisecond)) // past SlowWait (1 s)
	rg.useFS(sfs)
	rg.start()
	seq := uint64(0)
	for i := 0; i < 3; i++ {
		seq++
		if r, _ := rg.list(seq, KnownDownloads+`\cloud`, rg.inputKey); r != HelperFailed {
			t.Fatalf("the too slow folder %d: %v", i, r)
		}
		seq++
		if r, _ := rg.list(seq, KnownDownloads, rg.inputKey); r != OK {
			t.Fatalf("Downloads after the slow folder %d: %v", i, r)
		}
	}
	data := randBytes(100_000)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "after.bin"}); r != OK {
		t.Fatalf("upload after: %v", r)
	}
	if rg.svc.Counts.SlowEnds != 3 {
		t.Fatalf("slow ends %d", rg.svc.Counts.SlowEnds)
	}
}

// A helper that keeps hanging is still never started in a loop: after the two
// starts and MaxSlowRestarts given back, the session's files answer
// helper_failed at once.
func TestAlwaysSlowHelperIsNotStartedInALoop(t *testing.T) {
	rg := newRig(t)
	sfs := &slowFS{FS: rg.fs}
	rg.useFS(sfs)
	rg.start()
	sfs.d.Store(int64(1500 * time.Millisecond))
	for i := 1; i <= 2+MaxSlowRestarts; i++ {
		if r, _ := rg.svc.Handle(TList, []byte(KnownDownloads)); r != HelperFailed {
			t.Fatalf("list %d: %v", i, r)
		}
	}
	begin := time.Now()
	if r, _ := rg.svc.Handle(TList, []byte(KnownDownloads)); r != HelperFailed {
		t.Fatalf("after: %v", r)
	}
	if d := time.Since(begin); d > 200*time.Millisecond {
		t.Fatalf("a helper was started again (%s)", d)
	}
	if rg.svc.Counts.HelperStarts != 2+MaxSlowRestarts {
		t.Fatalf("starts %d", rg.svc.Counts.HelperStarts)
	}
}

// The session's end does not wait for a slow request: it ends the helper.
func TestTheEndDoesNotWaitForASlowRequest(t *testing.T) {
	rg := newRig(t)
	sfs := &slowFS{FS: rg.fs}
	rg.useFS(sfs)
	rg.start()
	if r, _ := rg.svc.Handle(TList, []byte(KnownDownloads)); r != OK {
		t.Fatalf("first: %v", r)
	}
	sfs.d.Store(int64(900 * time.Millisecond))
	go rg.svc.Handle(TList, []byte(KnownDownloads))
	time.Sleep(50 * time.Millisecond)
	begin := time.Now()
	rg.svc.End(false)
	if d := time.Since(begin); d > 600*time.Millisecond {
		t.Fatalf("the end waited %s", d)
	}
}

// An empty folder is a listing with no entries, never "e":null.
func TestAnEmptyFolderListsAsEmpty(t *testing.T) {
	rg := newRig(t)
	rg.fs.Mkdir(dl + `\empty`)
	rg.start()
	r, body := rg.list(1, KnownDownloads+`\empty`, rg.inputKey)
	if r != OK {
		t.Fatalf("%v", r)
	}
	var l struct {
		E []Entry `json:"e"`
	}
	if err := json.Unmarshal(body, &l); err != nil || l.E == nil || len(l.E) != 0 || !bytes.Contains(body, []byte(`"e":[]`)) {
		t.Fatalf("%q %v", body, err)
	}
}

// Documents redirected to the profile's root: known:documents\AppData\... is
// inside a known folder by its path, and still never an upload place of the strict table.
func TestAppDataIsNeverAnUploadPlace(t *testing.T) {
	if !supportRules {
		t.Skip("a managed PC takes it (tables_test.go)")
	}
	rg := newRig(t)
	home := `C:\Users\anna`
	rg.fs.KnownF[KnownDocuments] = home
	rg.fs.KnownF[knownProfile] = home
	rg.fs.KnownF[knownRoamingData] = home + `\AppData\Roaming`
	rg.fs.KnownF[knownLocalData] = home + `\AppData\Local`
	rg.fs.KnownF[knownLocalLowData] = home + `\AppData\LocalLow`
	for _, d := range []string{`\AppData\Local\Microsoft\WindowsApps`, `\AppData\Local\Programs\x`, `\AppData\LocalLow\y`, `\Work`} {
		rg.fs.Mkdir(home + d)
	}
	rg.start()
	for _, f := range []string{`\AppData\Local\Microsoft\WindowsApps`, `\AppData\Local\Programs\x`, `\AppData\LocalLow\y`, `\AppData`} {
		id, r := rg.upload(randBytes(1000), upOpts{folder: KnownDocuments + f, name: "a.exe"})
		if r != UploadPlace {
			t.Fatalf("%s: %v", f, r)
		}
		_ = id
	}
	if _, r := rg.upload(randBytes(1000), upOpts{folder: KnownDocuments + `\Work`, name: "a.txt"}); r != OK {
		t.Fatalf("Documents\\Work: %v", r)
	}
	for _, p := range rg.fs.Paths() {
		if strings.Contains(strings.ToLower(p), `\appdata\`) {
			t.Fatalf("written under AppData: %s", p)
		}
	}
}

// AppData reached through a link below a known folder (the resolved path) is
// refused too, without any redirection.
func TestAppDataThroughAJunctionIsRefused(t *testing.T) {
	if !supportRules {
		t.Skip("a managed PC takes it (tables_test.go)")
	}
	rg := newRig(t)
	rg.fs.KnownF[knownLocalData] = `C:\Users\anna\AppData\Local`
	rg.fs.Mkdir(`C:\Users\anna\AppData\Local\Programs`)
	rg.fs.Aliases[dl+`\progs`] = `C:\Users\anna\AppData\Local\Programs`
	rg.start()
	if _, r := rg.upload(randBytes(1000), upOpts{folder: KnownDownloads + `\progs`, name: "a.dll.txt"}); r != UploadPlace {
		t.Fatalf("%v", r)
	}
}

// A file with a second name (a hard link) is never resumed into and never read.
func TestAFileWithASecondNameIsNeitherResumedNorRead(t *testing.T) {
	m := NewMemFS()
	m.Volumes['C'] = &Volume{FS: "NTFS", Free: 1 << 40, Total: 1 << 40}
	m.Mkdir(dl)
	m.Put(dl+`\a.bin`+PartSuffix, []byte("0123456789"))
	m.Put(dl+`\b.bin`, []byte("secret"))
	d, err := m.OpenDir(dl)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenPart(`a.bin`+PartSuffix, 5); err != nil {
		t.Fatalf("one name: %v", err)
	} else {
		f.Close()
	}
	if f, _, err := d.OpenRead(`b.bin`); err != nil {
		t.Fatalf("one name: %v", err)
	} else {
		f.Close()
	}
	m.HardLink(dl+`\a.bin`+PartSuffix, 1)
	m.HardLink(dl+`\b.bin`, 1)
	if _, err := d.OpenPart(`a.bin`+PartSuffix, 5); !errors.Is(err, ErrDenied) {
		t.Fatalf("a part with a second name: %v", err)
	}
	if _, _, err := d.OpenRead(`b.bin`); !errors.Is(err, ErrDenied) {
		t.Fatalf("a file with a second name: %v", err)
	}

	// through the whole path: a download of it is denied, nothing reaches the page
	rg := newRig(t)
	rg.fs.Put(dl+`\linked.bin`, []byte("another file's bytes"))
	rg.fs.HardLink(dl+`\linked.bin`, 1)
	rg.start()
	if _, r, b := rg.download(KnownDownloads, "linked.bin", 20); r != Denied || len(b) != 0 {
		t.Fatalf("download: %v, %d bytes", r, len(b))
	}
}

// A commit that comes before every byte was written (the page committed when
// it had SENT the last byte) waits for the last byte, then renames.
func TestACommitBeforeTheLastByteWaitsForIt(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(300_000)
	half := 160 * 1024
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "early.bin", stopAt: half})
	waitAcked(t, rg, id, uint64(half))
	cw, err := rg.auth.Commit(rg.sid, "u1", id, sha256.Sum256(data), uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rg.ingest.FromPage(ctx, append(append([]byte{PCommit}, binary.BigEndian.AppendUint64(nil, id)...), cw...))
	select {
	case e := <-rg.page.ends:
		t.Fatalf("ended before the last byte: %v", e.r)
	case <-time.After(300 * time.Millisecond):
	}
	if _, ok := rg.fs.Get(dl + `\early.bin`); ok {
		t.Fatal("the file appeared before its last byte")
	}
	for off := uint64(half); off < uint64(len(data)); {
		n := uint64(DataMsg)
		if left := uint64(len(data)) - off; left < n {
			n = left
		}
		f := append([]byte{PData}, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), off)...)
		if err := rg.ingest.FromPage(ctx, append(f, data[off:off+n]...)); err != nil {
			t.Fatal(err)
		}
		off += n
	}
	if e := rg.page.waitEnd(t, id, 5*time.Second); e.r != OK {
		t.Fatalf("end: %v", e.r)
	}
	if got, _ := rg.fs.Get(dl + `\early.bin`); !bytes.Equal(got, data) {
		t.Fatal("the file on the PC is not the file sent")
	}
	if rg.worker.Counts.HeldForBytes != 1 {
		t.Fatalf("held %d", rg.worker.Counts.HeldForBytes)
	}
}

// A commit for another size than the transfer's is still refused at once.
func TestACommitForAnotherSizeStillEndsTheUpload(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(100_000)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "other.bin", stopAt: 40 * 1024})
	waitAcked(t, rg, id, 40*1024)
	// signed with the grant key directly: the app host would not sign it
	cw := Commit{Session: rg.sid, ID: id, Size: 50_000, SHA256: sha256.Sum256(data[:50_000])}.Sign(rg.gpriv)
	rg.ingest.FromPage(context.Background(), append(append([]byte{PCommit}, binary.BigEndian.AppendUint64(nil, id)...), cw...))
	if e := rg.page.waitEnd(t, id, 5*time.Second); e.r != SizeChanged {
		t.Fatalf("end: %v", e.r)
	}
}

// The session's files stay with the user signed in when its first helper
// started: another user at the console gets none of them.
func TestFilesStayWithTheFirstUser(t *testing.T) {
	rg := newRig(t)
	var user atomic.Value
	user.Store("S-1-5-21-1-1001")
	rg.start()
	rg.svc.User = func() (string, error) { return user.Load().(string), nil }
	if r, _ := rg.list(1, KnownDownloads, rg.inputKey); r != OK {
		t.Fatalf("first user: %v", r)
	}
	// the first user signs out (their helper ends with them), another signs in
	rg.helperMu.Lock()
	for _, e := range rg.helperEnd {
		e()
	}
	rg.helperMu.Unlock()
	user.Store("S-1-5-21-1-1002")
	if r, _ := rg.list(2, KnownDownloads, rg.inputKey); r != HelperFailed {
		t.Fatalf("the request the sign-out cut: %v", r)
	}
	if r, _ := rg.list(3, KnownDownloads, rg.inputKey); r != SessionEnded {
		t.Fatalf("another user: %v", r)
	}
	if _, r := rg.upload(randBytes(1000), upOpts{folder: KnownDownloads, name: "b.txt"}); r != SessionEnded {
		t.Fatalf("an upload for another user: %v", r)
	}
	if rg.svc.Counts.OtherUser < 2 {
		t.Fatalf("other user %d", rg.svc.Counts.OtherUser)
	}
	// nobody signed in
	user.Store("")
	if r, _ := rg.list(4, KnownDownloads, rg.inputKey); r != NoUser {
		t.Fatalf("nobody: %v", r)
	}
	// the first user is back: files again
	user.Store("S-1-5-21-1-1001")
	if r, _ := rg.list(5, KnownDownloads, rg.inputKey); r != OK {
		t.Fatalf("the first user back: %v", r)
	}
}
