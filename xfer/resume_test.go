// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// next: a new session on the same PC (same disk, same server, same keys).
func (rg *rig) next() *rig {
	n := &rig{t: rg.t, gpub: rg.gpub, gpriv: rg.gpriv, auth: rg.auth, fs: rg.fs, link: rg.link,
		rights: rg.rights, live: true, desk: "Default", inputKey: rg.inputKey}
	rand.Read(n.sid[:])
	rg.auth.OpenSession(n.sid, SessRow{Device: device, Link: rg.link, User: "u1", Team: "t1", Rights: rg.rights})
	return n
}

// waitAcked: until the PC acknowledged at least n bytes as written.
func waitAcked(t *testing.T, rg *rig, id, n uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rg.page.mu.Lock()
		a := rg.page.acked[id]
		rg.page.mu.Unlock()
		if a >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the PC never acknowledged %d bytes", n)
}

func waitWorker(t *testing.T, rg *rig) {
	t.Helper()
	select {
	case <-rg.wdone:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not end")
	}
}

// Resumable: a network drop keeps the part and the server's row keeps the bytes
// the PC acknowledged as WRITTEN; a new session continues from there under a
// new signature naming the old transfer and the offset; the whole-file hash
// on disk decides.
func TestResumeAfterADrop(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(5<<20 + 999)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "backup.zip", stopAt: 3 << 20, noCommit: true})
	waitAcked(t, rg, id, 2<<20)
	rg.pcConn.Close() // the network drops
	waitWorker(t, rg)
	time.Sleep(100 * time.Millisecond)
	part, ok := rg.fs.Get(dl + `\backup.zip` + PartSuffix)
	if !ok || len(part) < 2<<20 {
		t.Fatalf("the part was not kept for a resume (%v, %d bytes)", ok, len(part))
	}
	row := rg.auth.Row(id)
	if row.State != "failed" || row.Result != "session_ended" || row.BytesDone < 2<<20 || row.BytesDone > uint64(len(part)) {
		t.Fatalf("row after the drop: %+v (part %d)", row, len(part))
	}
	rg2 := rg.next()
	rg2.start()
	id2, r := rg2.upload(data, upOpts{resumeOf: id})
	if r != OK {
		t.Fatalf("resume: %v", r)
	}
	got, ok := rg.fs.Get(dl + `\backup.zip`)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("the resumed file is not the original")
	}
	if m, _ := rg.fs.Stream(dl+`\backup.zip`, "Zone.Identifier"); string(m) != MotW {
		t.Fatal("no Mark of the Web after a resume")
	}
	r2 := rg.auth.Row(id2)
	if r2.ResumeOf != id || r2.Offset != row.BytesDone || r2.State != "done" {
		t.Fatalf("resume row: %+v", r2)
	}
	if !strings.Contains(rg.auth.AuditText(), "stream_file_upload_resumed") {
		t.Fatal("no audit row for the resume")
	}
	// a second resume of the same transfer: refused
	if _, _, why := rg2.auth.Resume(rg2.sid, "u1", id, uint64(len(data))); why != "not_resumable" {
		t.Fatalf("a second resume: %q", why)
	}
}

// The hash is computed ON DISK: a part changed on the PC between the drop and
// the resume makes the joined file differ, and it is deleted, never renamed.
func TestResumeWithATamperedPartDiffers(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(3<<20 + 5)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "x.iso", stopAt: 2 << 20, noCommit: true})
	waitAcked(t, rg, id, 1<<20)
	rg.pcConn.Close()
	waitWorker(t, rg)
	time.Sleep(50 * time.Millisecond)
	p, _ := rg.fs.Get(dl + `\x.iso` + PartSuffix)
	p[10] ^= 1
	rg.fs.Put(dl+`\x.iso`+PartSuffix, p)
	rg.fs.mu.Lock()
	rg.fs.files[strings.ToLower(dl+`\x.iso`+PartSuffix)].streams["Zone.Identifier"] = []byte(MotW)
	rg.fs.mu.Unlock()
	rg2 := rg.next()
	rg2.start()
	if _, r := rg2.upload(data, upOpts{resumeOf: id}); r != Differs {
		t.Fatalf("resume over a changed part: %v", r)
	}
	if len(rg.fs.Paths()) != 0 {
		t.Fatalf("left: %v", rg.fs.Paths())
	}
}

// A compromised ingest cannot turn a fresh upload into a resume at an offset
// of its choosing: the offset and the transfer it resumes are signed.
func TestForgedResumeOffsetRefused(t *testing.T) {
	rg := newRig(t)
	ch := rg.hostile()
	w := rg.tr(21, Up, "a.bin", 1000).Sign(rg.gpriv)
	r := reader{b: w}
	_ = r
	// flip the offset field: version(1) devlen(1) dev link(8) sess(16) id(8) dir(1) size(8) cap(8) offset(8)
	off := 1 + 1 + len(device) + 8 + 16 + 8 + 1 + 8 + 8
	binary.BigEndian.PutUint64(w[off:], 500)
	rg.srvConn.Write(FTransfer, w)
	expectEnd(t, ch, BadAuth)
	// the replace flag likewise
	w = rg.tr(22, Up, "a.bin", 1000).Sign(rg.gpriv)
	w[off+8+8] = 1
	rg.srvConn.Write(FTransfer, w)
	expectEnd(t, ch, BadAuth)
}

// A revoke means stop, not pause: the part is deleted and nothing is resumable.
func TestRevokeDeletesThePartAndDropsFirst(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(4 << 20)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "big.bin", stopAt: 2 << 20, noCommit: true})
	// the revoke: ingest closes FIRST (drop-first), then the worker is told
	rg.ingest.Close(true)
	f := append([]byte{PData}, dataFrame(id, 2<<20, data[2<<20:2<<20+DataMsg])...)
	if err := rg.ingest.FromPage(context.Background(), f); err != ErrClosed || rg.ingest.Dropped.Load() == 0 {
		t.Fatalf("a page frame after the revoke was not dropped unread: %v", err)
	}
	rg.worker.Stop()
	waitWorker(t, rg)
	time.Sleep(100 * time.Millisecond)
	if _, ok := rg.fs.Get(dl + `\big.bin` + PartSuffix); ok {
		t.Fatal("the part survived a revoke")
	}
	rg.auth.MarkEnded(rg.sid, true)
	rg2 := rg.next()
	if _, _, why := rg2.auth.Resume(rg2.sid, "u1", id, uint64(len(data))); why != "not_resumable" {
		t.Fatalf("resume after a revoke: %q", why)
	}
}

// A transfer still running when the session's row closes fails in the
// same step, never left reading as nothing.
func TestMarkEndedFailsRunningTransfers(t *testing.T) {
	rg := newRig(t)
	ticket, id, _ := rg.auth.Request(rg.sid, "u1", Up, KnownDownloads, "a.txt", 10, false)
	if _, _, err := rg.auth.Authorize(ticket); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rg.auth.Authorize(ticket); err == nil {
		t.Fatal("a ticket was used twice")
	}
	rg.auth.MarkEnded(rg.sid, false)
	if r := rg.auth.Row(id); r.State != "failed" || r.Result != "session_ended" {
		t.Fatalf("%+v", r)
	}
}

// Locked during a transfer: it pauses, and goes on from where the PC
// is when the desktop is back; still locked after the grace: aborted, part
// deleted. None starts while locked.
func TestLockedMidTransferPausesThenGoesOn(t *testing.T) {
	rg := newRig(t)
	rg.start()
	rg.ingest.SetRate(24_000_000)
	data := randBytes(6 << 20)
	go func() {
		time.Sleep(400 * time.Millisecond)
		rg.setDesk("Winlogon")
		time.Sleep(400 * time.Millisecond)
		rg.setDesk("Default")
	}()
	_, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "p.bin"})
	if r != OK {
		t.Fatalf("after the lock: %v", r)
	}
	got, _ := rg.fs.Get(dl + `\p.bin`)
	if !bytes.Equal(got, data) {
		t.Fatal("the file differs after a pause")
	}
	rg.page.mu.Lock()
	sawPause := len(rg.page.paused) > 0
	rg.page.mu.Unlock()
	if !sawPause {
		t.Fatal("the page was never told the transfer paused")
	}
}

func TestLockedTooLongAbortsAndDeletes(t *testing.T) {
	rg := newRig(t)
	rg.start()
	rg.ingest.SetRate(8_000_000)
	data := randBytes(4 << 20)
	go func() { time.Sleep(300 * time.Millisecond); rg.setDesk("Winlogon") }()
	_, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "q.bin"})
	if r != LockedTooLong {
		t.Fatalf("%v", r)
	}
	time.Sleep(50 * time.Millisecond)
	if len(rg.fs.Paths()) != 0 {
		t.Fatalf("left: %v", rg.fs.Paths())
	}
	ticket, _, _ := rg.auth.Request(rg.sid, "u1", Up, KnownDownloads, "z.txt", 5, false)
	rg.ingest.FromPage(context.Background(), append([]byte{PStart}, ticket...))
	if e := rg.page.waitEnd(t, 0, 3*time.Second); e.r != Locked {
		t.Fatalf("a start while locked: %v", e.r)
	}
}

// ---- where a file may go: the helper's rules, on the RESOLVED path ---------

func TestWhereAFileMayGo(t *testing.T) {
	const docs = `C:\Users\anna\Documents`
	setup := func() *MemFS {
		rg := newRig(t)
		fs := rg.fs
		// a junction inside Downloads to the user's Startup folder
		fs.Mkdir(dl + `\j`)
		fs.Aliases[dl+`\j`] = fs.StartF[0]
		// a junction inside Downloads to a share (the PC would authenticate)
		fs.Mkdir(`\\evil\share`)
		fs.Mkdir(dl + `\n`)
		fs.Aliases[dl+`\n`] = `\\evil\share`
		// A junction inside Downloads to a per-user folder on the PATH,
		// one inside Documents to its PowerShell folder, and that folder by
		// its 8.3 name
		fs.Mkdir(`C:\Users\anna\AppData\Local\Microsoft\WindowsApps`)
		fs.Mkdir(dl + `\apps`)
		fs.Aliases[dl+`\apps`] = `C:\Users\anna\AppData\Local\Microsoft\WindowsApps`
		fs.Mkdir(docs + `\WindowsPowerShell`)
		fs.Mkdir(docs + `\PowerShell\Modules`)
		fs.Mkdir(docs + `\WINDOW~1`)
		fs.Aliases[docs+`\WINDOW~1`] = docs + `\WindowsPowerShell`
		fs.Mkdir(docs + `\ps7`)
		fs.Aliases[docs+`\ps7`] = docs + `\PowerShell`
		fs.Mkdir(dl + `\ro`)
		fs.ReadOnly = append(fs.ReadOnly, dl+`\ro`)
		fs.Put(dl+`\exists.txt`, []byte("old"))
		return fs
	}
	cases := []struct {
		folder, name string
		size         uint64
		want         Result
		prep         func(fs *MemFS)
	}{
		{KnownDownloads, "ok.txt", 10, OK, nil},
		{KnownDownloads + `\sub`, "ok.txt", 10, OK, nil},
		{KnownDownloads + `\j`, "evil.txt", 10, StartupFolder, nil},
		{KnownDownloads + `\n`, "a.txt", 10, NetworkPath, nil},
		{KnownDownloads + `\nope`, "a.txt", 10, NotFound, nil},
		{KnownDownloads + `\ro`, "x.dll", 10, Denied, nil},
		{KnownDownloads, "exists.txt", 10, Exists, nil},
		// Never by an absolute path, even one that is Downloads
		{dl, "a.txt", 10, UploadPlace, nil},
		{`C:\Users\anna\AppData\Local\Programs\x`, "version.dll", 10, UploadPlace, nil},
		{fs0StartF, "all.txt", 10, UploadPlace, nil},
		// the upload places, on the RESOLVED path
		{KnownDownloads + `\apps`, "winget.exe", 10, UploadPlace, nil},
		{KnownDocuments + `\WindowsPowerShell`, "profile.ps1", 10, UploadPlace, nil},
		{KnownDocuments + `\powershell\Modules`, "x.psm1", 10, UploadPlace, nil},
		{KnownDocuments + `\WINDOW~1`, "profile.ps1", 10, UploadPlace, nil},
		{KnownDocuments + `\ps7`, "profile.ps1", 10, UploadPlace, nil},
		// Explorer-read files, by name
		{KnownDesktop, "evil.lnk", 10, ExplorerFile, nil},
		{KnownDesktop, "Share.URL", 10, ExplorerFile, nil},
		{KnownDesktop, "desktop.ini", 10, ExplorerFile, nil},
		{KnownDesktop, "x.library-ms", 10, ExplorerFile, nil},
		{KnownDesktop, "x.searchConnector-ms", 10, ExplorerFile, nil},
		{KnownDesktop, "y.scf", 10, ExplorerFile, nil},
		// a known folder the user's Folder Redirection put on a share: allowed
		{KnownDocuments, "redirected.txt", 10, OK, func(fs *MemFS) {
			fs.Mkdir(`\\fileserver\home\anna\Documents`)
			fs.KnownF[KnownDocuments] = `\\fileserver\home\anna\Documents`
		}},
		// Desktop on a FAT32 stick, and on a nearly full disk
		{KnownDesktop, "stick.txt", 10, NoMotW, func(fs *MemFS) { fs.Mkdir(`E:\Desk`); fs.KnownF[KnownDesktop] = `E:\Desk` }},
		{KnownDesktop, "huge.bin", 100 << 20, DiskFull, func(fs *MemFS) {
			fs.Volumes['D'] = &Volume{FS: "NTFS", Free: 1500 << 20, Total: 2 << 30} // under 2 GiB would be left
			fs.Mkdir(`D:\Desk`)
			fs.KnownF[KnownDesktop] = `D:\Desk`
		}},
	}
	for _, c := range cases {
		fs := setup()
		if c.prep != nil {
			c.prep(fs)
		}
		h := &helperState{fs: fs}
		if got := h.openUp(c.folder, c.name, c.size, 0, false); got != c.want {
			t.Errorf("%s \\ %s: %v, want %v", c.folder, c.name, got, c.want)
		}
		h.closeUp(true)
		for _, p := range fs.Paths() {
			l := strings.ToLower(p)
			if strings.Contains(l, "startup") || strings.HasPrefix(p, `E:`) || strings.HasPrefix(p, `\\`) ||
				strings.Contains(l, "powershell") || strings.Contains(l, "windowsapps") || strings.Contains(l, `\programs\`) {
				t.Fatalf("%s \\ %s: written where it must not be: %s", c.folder, c.name, p)
			}
		}
	}
	// ExplorerFilesAllowed lifts the Explorer-file rule only
	ExplorerFilesAllowed = true
	defer func() { ExplorerFilesAllowed = false }()
	h := &helperState{fs: setup()}
	if got := h.openUp(KnownDesktop, "evil.lnk", 10, 0, false); got != OK {
		t.Fatalf("with the switch on: %v", got)
	}
	h.closeUp(true)
}

const fs0StartF = `C:\Users\anna\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`

func TestOverwriteOnlyWhenConfirmed(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(dl+`\report.pdf`, []byte("old"))
	rg.start()
	data := randBytes(5000)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "report.pdf"}); r != Exists {
		t.Fatalf("without Replace: %v", r)
	}
	if got, _ := rg.fs.Get(dl + `\report.pdf`); string(got) != "old" {
		t.Fatal("overwritten without Replace")
	}
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "report.pdf", replace: true}); r != OK {
		t.Fatalf("with Replace: %v", r)
	}
	if got, _ := rg.fs.Get(dl + `\report.pdf`); !bytes.Equal(got, data) {
		t.Fatal("not replaced")
	}
	if m, _ := rg.fs.Stream(dl+`\report.pdf`, "Zone.Identifier"); string(m) != MotW {
		t.Fatal("a replaced file without the mark")
	}
}

// the security software removes the file: "removed", never "differs"
// and never "done"; on close (the usual case) and on the first write.
func TestRemovedBySecuritySoftware(t *testing.T) {
	for _, onWrite := range []bool{false, true} {
		rg := newRig(t)
		if onWrite {
			rg.fs.AVOnWrite = "eicar"
		} else {
			rg.fs.AVOnClose = "eicar"
		}
		rg.start()
		_, r := rg.upload([]byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`), upOpts{folder: KnownDownloads, name: "eicar.com"})
		if r != Removed {
			t.Fatalf("onWrite=%v: %v", onWrite, r)
		}
		if !onWrite && rg.svc.Counts.Removed != 1 {
			t.Fatal("not counted")
		}
		select {
		case err := <-rg.wdone:
			t.Fatalf("the session's files part ended: %v", err)
		default:
		}
	}
}

// The cleaner deletes exactly the parts the server lists, older than a
// day, by name and suffix, never a reparse point.
func TestCleanerDeletesOnlyListedParts(t *testing.T) {
	rg := newRig(t)
	var clock sync.Mutex
	now := time.Now()
	rg.auth.Now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	rg.start()
	data := randBytes(3 << 20)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "old.bin", stopAt: 2 << 20, noCommit: true})
	waitAcked(t, rg, id, 1<<20)
	rg.pcConn.Close()
	waitWorker(t, rg)
	time.Sleep(50 * time.Millisecond)
	rg.fs.Put(dl+`\other.txt`+PartSuffix, []byte("not ours to clean"))
	rg.fs.Put(dl+`\link.bin`+PartSuffix, []byte("a planted link"))
	rg.fs.MarkReparse(dl + `\link.bin` + PartSuffix)
	clock.Lock()
	now = now.Add(25 * time.Hour)
	clock.Unlock()
	rg2 := rg.next()
	rg2.start()
	cw := rg.auth.CleanFor(rg2.sid)
	if rg.auth.Row(id).Cleaned {
		t.Fatal("the row says cleaned when the list was only SENT")
	}
	r, body := rg2.svc.Handle(TClean, cw)
	if r != OK || len(body) != 2 || body[0] != 1 || Result(body[1]) != OK {
		t.Fatalf("clean: %v %v", r, body)
	}
	rg.auth.Cleaned(rg2.sid, []Result{Result(body[1])})
	if _, ok := rg.fs.Get(dl + `\old.bin` + PartSuffix); ok {
		t.Fatal("the listed part was not deleted")
	}
	if _, ok := rg.fs.Get(dl + `\other.txt` + PartSuffix); !ok {
		t.Fatal("an unlisted part was deleted")
	}
	// a clean signed for another session, or by another key: refused
	if r, _ := rg.svc.Handle(TClean, cw); r == OK {
		t.Fatal("a clean for another session was taken")
	}
	// the planted reparse point is never deleted, even when listed
	h := &helperState{fs: rg.fs}
	if r, _ := h.do(HClean, appendStr(appendStr(nil, KnownDownloads), "link.bin")); r != Denied {
		t.Fatalf("a reparse point: %v", r)
	}
	if rg.auth.Row(id).Cleaned != true {
		t.Fatal("the row does not say it was cleaned")
	}
}

// ---- the server's rules (the stand-in) ----------------------------------------

func TestTheAppHostsLimits(t *testing.T) {
	rg := newRig(t)
	a := rg.auth
	if _, _, why := a.Request(rg.sid, "u1", Up, KnownDownloads, "big.iso", MaxCap+1, false); why != "too_big" {
		t.Fatalf("over 1 GiB: %q", why)
	}
	if _, _, why := a.Request(rg.sid, "u1", Up, KnownDownloads, "x\u202etxt.exe", 10, false); why != RefInvisible {
		t.Fatalf("a direction mark: %q", why)
	}
	if _, _, why := a.Request(rg.sid, "u1", Up, `\\host\share`, "a.txt", 10, false); why != RefNetwork {
		t.Fatalf("a network folder: %q", why)
	}
	if _, _, why := a.Request(rg.sid, "u2", Up, KnownDownloads, "a.txt", 10, false); why != "no_session" {
		t.Fatalf("another person: %q", why)
	}
	if _, _, why := a.Request(rg.sid, "u1", Up, KnownDownloads, "a.txt", 10, false); why != "" {
		t.Fatal(why)
	}
	if _, _, why := a.Request(rg.sid, "u1", Up, KnownDownloads, "b.txt", 10, false); why != "one_at_a_time" {
		t.Fatalf("a second upload at once: %q", why)
	}
	if _, _, why := a.Request(rg.sid, "u1", Down, KnownDownloads, "c.txt", 10, false); why != "" {
		t.Fatalf("one download beside one upload: %q", why)
	}
	// the team's day
	rg2 := newRig(t)
	rg2.auth.TeamDayCap = 1 << 20
	if _, _, why := rg2.auth.Request(rg2.sid, "u1", Up, KnownDownloads, "a.bin", 2<<20, false); why != "team_day_cap" {
		t.Fatalf("over the team's day: %q", why)
	}
	// a session without files
	rg3 := newRig(t)
	rg3.auth.OpenSession(rg3.sid, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: grant.View | grant.Input})
	if _, _, why := rg3.auth.Request(rg3.sid, "u1", Up, KnownDownloads, "a.bin", 2, false); why != "no_right" {
		t.Fatalf("without files: %q", why)
	}
}

func TestTeamDayCountsBytesMoved(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(100_000)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "a.bin"}); r != OK {
		t.Fatal(r)
	}
	if got := rg.auth.TeamDay("t1"); got != 100_000 {
		t.Fatalf("team day after one upload: %d", got)
	}
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "a.bin"}); r != Exists {
		t.Fatal(r)
	}
	if got := rg.auth.TeamDay("t1"); got != 100_000 {
		t.Fatalf("a refused upload was counted: %d", got)
	}
}
