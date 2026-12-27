// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// Regression tests: each test here failed on
// the code before its fix.

func noParts(t *testing.T, fs *MemFS, what string) {
	t.Helper()
	for _, p := range fs.Paths() {
		if strings.HasSuffix(strings.ToLower(p), PartSuffix) {
			t.Fatalf("%s: a part was left: %s", what, p)
		}
	}
}

// The rights change reaches the
// service (svcpipe's OnSessionEnd) BEFORE the worker's files abort. The part
// must be gone.
func TestEndBeforeAbortDeletesThePart(t *testing.T) {
	rg := newRig(t)
	viewOK := true
	var vmu sync.Mutex
	svc := &Service{GrantPub: rg.gpub, Device: device, StartHelper: rg.startHelper, HelperWait: 300 * time.Millisecond,
		View: func() (SessionView, bool) { v, _ := rg.view(); vmu.Lock(); defer vmu.Unlock(); return v, viewOK }}
	t.Cleanup(func() {
		rg.helperMu.Lock()
		for _, e := range rg.helperEnd {
			e()
		}
		rg.helperMu.Unlock()
	})
	tr := Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: 9, Dir: Up, Folder: KnownDownloads, Name: "a.bin", Size: 64 << 10, Cap: MaxCap}
	if r, _ := svc.Handle(TTransfer, tr.Sign(rg.gpriv)); r != OK {
		t.Fatalf("transfer: %v", r)
	}
	req := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 9), 0)
	if r, _ := svc.Handle(TWrite, append(req, make([]byte, 16<<10)...)); r != OK {
		t.Fatalf("write: %v", r)
	}
	svc.End(true) // svcpipe's OnSessionEnd on a rights change: a revoke
	vmu.Lock()
	viewOK = false
	vmu.Unlock()
	svc.Handle(TAbort, append(binary.BigEndian.AppendUint64(nil, 9), AbortDelete)) // the worker's, second
	noParts(t, rg.fs, "a rights change before the worker's abort")
	if svc.Counts.EndDeleted != 1 {
		t.Fatalf("End deleted %d parts", svc.Counts.EndDeleted)
	}
}

// ---- the real svcpipe.Server in front of the files gate -------------------

type plat struct{}

func (plat) ShowNotice(en, el, mark string) (string, error) { return "shown", nil }
func (plat) EndNotice()                                     {}
func (plat) NudgeNotice()                                   {}
func (plat) SASPolicy() string                              { return "services" }
func (plat) CtrlAltDel() error                              { return nil }
func (plat) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	return nil, nil, nil, svcpipe.ErrNoUser
}

// With the REAL svcpipe.Server: a renew with other rights arrives on
// the service pipe while an upload is active; svcpipe ends the session as a
// revoke and the files gate deletes the part itself, before the worker's
// abort (which then finds nothing to do).
func TestRightsChangeOnTheServicePipeFirstDeletesThePart(t *testing.T) {
	rg := newRig(t)
	srv := &svcpipe.Server{P: plat{}, GrantPub: rg.gpub, Device: device, Skew: time.Minute}
	svc := &Service{GrantPub: rg.gpub, Device: device, StartHelper: rg.startHelper, HelperWait: 300 * time.Millisecond,
		View: func() (SessionView, bool) {
			sid, link, rights, live, ok := srv.View()
			return SessionView{Session: sid, Link: link, Rights: rights, Live: live}, ok
		}}
	srv.OnSessionEnd = svc.End
	t.Cleanup(func() {
		rg.helperMu.Lock()
		for _, e := range rg.helperEnd {
			e()
		}
		rg.helperMu.Unlock()
	})
	// the start grant, registered by the service itself
	n, _ := grant.NewNonce()
	_, box, _ := grant.NewBox()
	g := grant.Grant{Session: rg.sid, Link: rg.link, Rights: grant.View | grant.Input | grant.Files, Expiry: time.Now().Add(time.Minute).Unix(), Kind: grant.Start, Name: "Maria"}
	w, _, err := grant.Issue(rg.gpriv, n, device, box, g)
	if err != nil {
		t.Fatal(err)
	}
	p := append(append(append([]byte{}, n[:]...), box[:]...), byte(len(device)))
	if r, _ := srv.Handle(svcpipe.TNotice, append(append(p, device...), w[:]...)); r != input.Applied {
		t.Fatalf("notice: %v", r)
	}
	tr := Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: 4, Dir: Up, Folder: KnownDownloads, Name: "a.bin", Size: 64 << 10, Cap: MaxCap}
	if r, _ := svc.Handle(TTransfer, tr.Sign(rg.gpriv)); r != OK {
		t.Fatalf("transfer: %v", r)
	}
	req := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 4), 0)
	if r, _ := svc.Handle(TWrite, append(req, make([]byte, 16<<10)...)); r != OK {
		t.Fatalf("write: %v", r)
	}
	// the renew with other rights (files gone), on the service pipe, FIRST
	n2, _ := grant.NewNonce()
	g2 := g
	g2.Kind, g2.Rights, g2.Name = grant.Renew, grant.View|grant.Input, ""
	w2, _, err := grant.Issue(rg.gpriv, n2, device, box, g2)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := srv.Handle(svcpipe.TRenew, append(append(append([]byte{}, n2[:]...), box[:]...), w2[:]...)); r != input.RightsChanged {
		t.Fatalf("renew: %v", r)
	}
	if r, _ := svc.Handle(TAbort, append(binary.BigEndian.AppendUint64(nil, 4), AbortDelete)); r != NotActive {
		t.Fatalf("the worker's abort, second: %v", r)
	}
	noParts(t, rg.fs, "a rights change on the service pipe first")
}

// A plain end (the pipe or the worker says "not a revoke") keeps a
// part with bytes written; one with nothing written is deleted.
func TestPlainEndKeepsAWrittenPart(t *testing.T) {
	rg := newRig(t)
	rg.start()
	tr := rg.tr(3, Up, "keep.bin", 64<<10)
	if r, _ := rg.svc.Handle(TTransfer, tr.Sign(rg.gpriv)); r != OK {
		t.Fatal(r)
	}
	if r, _ := rg.svc.Handle(TWrite, dataFrame(3, 0, make([]byte, 16<<10))); r != OK {
		t.Fatal(r)
	}
	rg.svc.End(false)
	if _, ok := rg.fs.Get(dl + `\keep.bin` + PartSuffix); !ok {
		t.Fatal("a drop deleted a written part")
	}
}

// The clean list holds every part the PC has not confirmed gone
// (a revoke at once, a drop after 24 h), never a part a row may still use,
// and a row is "cleaned" only from the PC's answer.
func TestCleanListsEveryUnconfirmedPart(t *testing.T) {
	gpub, gpriv, _ := ed25519Key()
	a := NewAuthority(gpriv)
	now := time.Now()
	a.Now = func() time.Time { return now }
	var sid, sid2 [16]byte
	rand.Read(sid[:])
	rand.Read(sid2[:])
	rights := grant.View | grant.Input | grant.Files
	a.OpenSession(sid, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	start := func(name string) uint64 {
		tk, id, why := a.Request(sid, "u1", Up, KnownDownloads, name, 100, false)
		if why != "" {
			t.Fatal(why)
		}
		if _, _, err := a.Authorize(tk); err != nil {
			t.Fatal(err)
		}
		return id
	}
	rev := start("revoked.bin")
	a.Progress(rev, 50)
	a.MarkEnded(sid, true) // revoked
	a.OpenSession(sid, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	// an older row of the SAME name that failed: its part name is the one the
	// drop below may still continue, so it must not be listed either
	older := start("dropped.bin")
	a.Done(older, Differs, 0, [32]byte{})
	drop := start("dropped.bin")
	a.Progress(drop, 50)
	a.Done(drop, SessionEnded, 50, [32]byte{})
	diff := start("differs.bin")
	a.Done(diff, Differs, 0, [32]byte{})
	// a part a NEW row may continue: a drop of "dropped.bin" is resumable,
	// so an older failed row of the same name must not get it deleted
	a.OpenSession(sid2, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	w := a.CleanFor(sid2)
	c, err := ParseClean(gpub, w)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, p := range c.Parts {
		names[p.Name] = true
	}
	if !names["revoked.bin"] || !names["differs.bin"] || names["dropped.bin"] || len(c.Parts) != 2 {
		t.Fatalf("the clean list: %+v", c.Parts)
	}
	if a.Row(rev).Cleaned {
		t.Fatal("cleaned on SENDING the list")
	}
	// the PC answers: the first gone, the second denied (a reparse point)
	a.Cleaned(sid2, []Result{OK, Denied})
	first := map[string]uint64{"revoked.bin": rev, "differs.bin": diff}[c.Parts[0].Name]
	second := map[string]uint64{"revoked.bin": rev, "differs.bin": diff}[c.Parts[1].Name]
	if !a.Row(first).Cleaned || a.Row(second).Cleaned {
		t.Fatal("Cleaned does not follow the PC's answer")
	}
	// a count that does not match changes nothing
	a.CleanFor(sid2)
	a.Cleaned(sid2, []Result{OK, OK, OK})
	if a.Row(second).Cleaned {
		t.Fatal("an answer of the wrong length was taken")
	}
	// after 24 h the drop is listed too
	now = now.Add(25 * time.Hour)
	c, _ = ParseClean(gpub, a.CleanFor(sid2))
	names = map[string]bool{}
	for _, p := range c.Parts {
		names[p.Name] = true
	}
	if !names["dropped.bin"] || !names["differs.bin"] {
		t.Fatalf("after 24 h: %+v", c.Parts)
	}
}

// On the PC: the helper never deletes the part an open upload is
// writing, even when a clean list names it.
func TestCleanNeverTakesTheOpenPart(t *testing.T) {
	rg := newRig(t)
	h := &helperState{fs: rg.fs}
	if r := h.openUp(KnownDownloads, "busy.bin", 100, 0, false); r != OK {
		t.Fatal(r)
	}
	if r, _ := h.do(HClean, appendStr(appendStr(nil, KnownDownloads), "busy.bin")); r != Busy {
		t.Fatalf("clean of the open part: %v", r)
	}
	if _, ok := rg.fs.Get(dl + `\busy.bin` + PartSuffix); !ok {
		t.Fatal("the open part was deleted")
	}
}

func ed25519Key() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// At the service: the files connection closed first, so the worker
// aborted as a DROP (the part kept); the session's revoke reaches the
// service after. The kept part is deleted then.
func TestDropThenRevokeDeletesTheKeptPart(t *testing.T) {
	rg := newRig(t)
	rg.start()
	if r, _ := rg.svc.Handle(TTransfer, rg.tr(3, Up, "late.bin", 64<<10).Sign(rg.gpriv)); r != OK {
		t.Fatal(r)
	}
	if r, _ := rg.svc.Handle(TWrite, dataFrame(3, 0, make([]byte, 16<<10))); r != OK {
		t.Fatal(r)
	}
	if r, _ := rg.svc.Handle(TAbort, append(binary.BigEndian.AppendUint64(nil, 3), AbortKeep)); r != OK {
		t.Fatal(r)
	}
	if _, ok := rg.fs.Get(dl + `\late.bin` + PartSuffix); !ok {
		t.Fatal("the drop did not keep the part")
	}
	rg.svc.End(true)
	noParts(t, rg.fs, "a drop, then the session's revoke")
}

// svcpipe's TEnd carries exactly one reason byte (0 or 1).
func TestSessionEndCarriesItsReason(t *testing.T) {
	srv := &svcpipe.Server{P: plat{}, Device: device}
	var got []bool
	srv.OnSessionEnd = func(r bool) { got = append(got, r) }
	for _, p := range [][]byte{nil, {2}, {0, 1}} {
		if r, _ := srv.Handle(svcpipe.TEnd, p); r != input.BadBody {
			t.Fatalf("TEnd %v: %v", p, r)
		}
	}
	if r, _ := srv.Handle(svcpipe.TEnd, []byte{1}); r != input.Applied {
		t.Fatal(r)
	}
}

// ---- the server's words and the day cap -------------------------------------

func authRig(t *testing.T) (*AuthorityStandIn, [16]byte, *time.Time) {
	_, gpriv, _ := ed25519Key()
	a := NewAuthority(gpriv)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	var sid [16]byte
	rand.Read(sid[:])
	a.OpenSession(sid, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: grant.View | grant.Input | grant.Files})
	return a, sid, &now
}

func lastWords(a *AuthorityStandIn) string { return a.Audit[len(a.Audit)-1].Words }

// (a) "verified" needs a commit issued for THAT row; and a fresh one.
func TestVerifiedNeedsACommitForTheRow(t *testing.T) {
	a, sid, _ := authRig(t)
	tk, id, _ := a.Request(sid, "u1", Up, KnownDownloads, "a.bin", 100, false)
	a.Authorize(tk)
	a.Done(id, OK, 100, [32]byte{}) // a compromised ingest: OK with no commit ever signed
	if w := lastWords(a); w != "the PC reported" || !a.Row(id).PCWord {
		t.Fatalf("OK without a commit: %q", w)
	}
	tk, id, _ = a.Request(sid, "u1", Up, KnownDownloads, "b.bin", 100, false)
	a.Authorize(tk)
	if _, err := a.Commit(sid, "u1", id, [32]byte{1}, 100); err != nil {
		t.Fatal(err)
	}
	a.Done(id, OK, 100, [32]byte{})
	if w := lastWords(a); w != "verified" {
		t.Fatalf("with its commit: %q", w)
	}
	// A resumed upload has no hash of the service's own
	tk, id, _ = a.Request(sid, "u1", Up, KnownDownloads, "c.bin", 100, false)
	a.Authorize(tk)
	a.Progress(id, 40)
	a.Done(id, SessionEnded, 40, [32]byte{})
	tk, id2, why := a.Resume(sid, "u1", id, 100)
	if why != "" {
		t.Fatal(why)
	}
	a.Authorize(tk)
	a.Commit(sid, "u1", id2, [32]byte{2}, 100)
	a.Done(id2, OK, 100, [32]byte{})
	if w := lastWords(a); w != "the PC reported" {
		t.Fatalf("a resumed upload: %q", w)
	}
}

// (c) a size under the offset never wraps the counter.
func TestSizeIsClamped(t *testing.T) {
	a, sid, _ := authRig(t)
	tk, id, _ := a.Request(sid, "u1", Up, KnownDownloads, "c.bin", 1000, false)
	a.Authorize(tk)
	a.Progress(id, 400)
	a.Done(id, SessionEnded, 400, [32]byte{})
	tk, id2, _ := a.Resume(sid, "u1", id, 1000)
	a.Authorize(tk)
	a.Done(id2, OK, 10, [32]byte{}) // under the offset (400)
	if d := a.TeamDay("t1"); d > 1000 {
		t.Fatalf("the day counter wrapped: %d", d)
	}
	if r := a.Row(id2); r.BytesDone != 400 {
		t.Fatalf("bytes_done %d", r.BytesDone)
	}
}

// (d) every end corrects the reservation, on the day it was made.
func TestReservationNeverLeaks(t *testing.T) {
	a, sid, now := authRig(t)
	// a request never started: its ticket expires and frees everything
	if _, _, why := a.Request(sid, "u1", Up, KnownDownloads, "never.bin", 1<<30, false); why != "" {
		t.Fatal(why)
	}
	if a.TeamDay("t1") != 1<<30 {
		t.Fatal("not reserved")
	}
	*now = now.Add(TicketLife + time.Second)
	if _, _, why := a.Request(sid, "u1", Up, KnownDownloads, "next.bin", 10, false); why != "" {
		t.Fatalf("an expired ticket still blocks: %q", why)
	}
	if d := a.TeamDay("t1"); d != 10 {
		t.Fatalf("the expired reservation leaked: %d", d)
	}
	// MarkEnded before Done: the bytes moved count, the reservation goes
	a2, sid2, _ := authRig(t)
	tk, id, _ := a2.Request(sid2, "u1", Up, KnownDownloads, "x.bin", 1000, false)
	a2.Authorize(tk)
	a2.Progress(id, 100)
	a2.MarkEnded(sid2, false)
	a2.Done(id, SessionEnded, 100, [32]byte{}) // late: ignored
	if d := a2.TeamDay("t1"); d != 100 {
		t.Fatalf("after MarkEnded: %d", d)
	}
	// across UTC midnight: corrected on the day it was reserved
	a3, sid3, now3 := authRig(t)
	*now3 = time.Date(2026, 12, 18, 23, 59, 30, 0, time.UTC)
	tk, id, _ = a3.Request(sid3, "u1", Up, KnownDownloads, "m.bin", 1000, false)
	a3.Authorize(tk)
	a3.Commit(sid3, "u1", id, [32]byte{}, 1000)
	*now3 = now3.Add(time.Minute)
	a3.Done(id, OK, 1000, [32]byte{})
	if d := a3.day["t1|2026-12-18"]; d != 1000 {
		t.Fatalf("the reserving day: %d", d)
	}
	if d := a3.day["t1|2026-12-19"]; d != 0 {
		t.Fatalf("the next day was charged too: %d", d)
	}
}

// ---- the grant runs out mid-transfer ----------------------------------------

func TestExpiryMidUploadDeletesThePart(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(3 << 20)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "exp.bin", stopAt: 2 << 20, noCommit: true})
	waitAcked(t, rg, id, 2<<20) // every frame the page sent is written: nothing more arrives
	rg.setLive(false)           // no renew came; no more data frames either
	if e := rg.page.waitEnd(t, id, 5*time.Second); e.r != Expired {
		t.Fatalf("end: %v", e.r)
	}
	time.Sleep(50 * time.Millisecond)
	noParts(t, rg.fs, "an expired grant")
}

// ---- the locked-PC rule for the commit and the clean ------------------------

func TestCommitWaitsForTheUnlock(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(200_000)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "late.bin", noCommit: true})
	waitAcked(t, rg, id, uint64(len(data)))
	rg.setDesk("Winlogon") // Win+L after the last byte, before the commit
	time.Sleep(250 * time.Millisecond)
	sum := sha256.Sum256(data)
	cw, err := rg.auth.Commit(rg.sid, "u1", id, sum, uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	rg.ingest.FromPage(context.Background(), append(append([]byte{PCommit}, binary.BigEndian.AppendUint64(nil, id)...), cw...))
	time.Sleep(300 * time.Millisecond) // under the grace (600 ms)
	if _, ok := rg.fs.Get(dl + `\late.bin`); ok {
		t.Fatal("the file appeared on a locked PC")
	}
	rg.setDesk("Default")
	if e := rg.page.waitEnd(t, id, 5*time.Second); e.r != OK {
		t.Fatalf("after the unlock: %v", e.r)
	}
	if got, _ := rg.fs.Get(dl + `\late.bin`); !bytes.Equal(got, data) {
		t.Fatal("the file after the unlock")
	}
}

func TestCommitLockedPastTheGraceAborts(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(200_000)
	id, _ := rg.upload(data, upOpts{folder: KnownDownloads, name: "gone.bin", noCommit: true})
	waitAcked(t, rg, id, uint64(len(data)))
	rg.setDesk("Winlogon")
	time.Sleep(250 * time.Millisecond)
	cw, _ := rg.auth.Commit(rg.sid, "u1", id, sha256.Sum256(data), uint64(len(data)))
	rg.ingest.FromPage(context.Background(), append(append([]byte{PCommit}, binary.BigEndian.AppendUint64(nil, id)...), cw...))
	if e := rg.page.waitEnd(t, id, 5*time.Second); e.r != LockedTooLong {
		t.Fatalf("end: %v", e.r)
	}
	time.Sleep(50 * time.Millisecond)
	if len(rg.fs.Paths()) != 0 {
		t.Fatalf("left: %v", rg.fs.Paths())
	}
}

func TestCleanWaitsForTheUnlock(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(dl+`\old.bin`+PartSuffix, []byte("left by a revoke"))
	ch := rg.hostile()
	rg.setDesk("Winlogon")
	time.Sleep(250 * time.Millisecond)
	c := Clean{Device: device, Session: rg.sid, Parts: []Part{{KnownDownloads, "old.bin"}}}
	rg.srvConn.Write(FClean, c.Sign(rg.gpriv))
	time.Sleep(150 * time.Millisecond)
	if _, ok := rg.fs.Get(dl + `\old.bin` + PartSuffix); !ok {
		t.Fatal("a part was deleted on a locked PC")
	}
	rg.setDesk("Default")
	tm := time.After(5 * time.Second)
	for {
		select {
		case f := <-ch:
			if f.typ == FCleaned {
				if len(f.p) != 2 || f.p[0] != 1 || Result(f.p[1]) != OK {
					t.Fatalf("the clean's answer: %v", f.p)
				}
				noParts(t, rg.fs, "the clean after the unlock")
				return
			}
		case <-tm:
			t.Fatal("no clean answer after the unlock")
		}
	}
}

// ---- listing sequence and transfer timeout ----------------------------------

// (a) a relay that drops the files connection cannot replay the page's
// earlier list requests on the next one of the same session.
func TestListSeqLivesInTheSession(t *testing.T) {
	shared := &ListSeq{}
	rg := newRig(t)
	rg.listSeq = shared
	rg.start()
	if r, _ := rg.list(7, KnownDownloads, rg.inputKey); r != OK {
		t.Fatal(r)
	}
	rg.stop()
	rg2 := &rig{t: t, gpub: rg.gpub, gpriv: rg.gpriv, auth: rg.auth, fs: rg.fs, link: rg.link, sid: rg.sid,
		rights: rg.rights, live: true, desk: "Default", inputKey: rg.inputKey, listSeq: shared}
	rg2.start()
	if r, _ := rg2.list(7, KnownDownloads, rg.inputKey); r != Replayed {
		t.Fatalf("the replayed list on a new connection: %v", r)
	}
	if r, _ := rg2.list(8, KnownDownloads, rg.inputKey); r != OK {
		t.Fatal(r)
	}
}

type recSvc struct {
	mu    sync.Mutex
	asked []byte
	ans   map[byte]Result
	abort []byte
}

func (s *recSvc) Ask(typ byte, p []byte) (Result, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, typ)
	if typ == TAbort {
		s.abort = append([]byte(nil), p...)
	}
	return s.ans[typ], nil
}

type nullConn struct{}

func (nullConn) Write(byte, []byte) error    { return nil }
func (nullConn) Read() (byte, []byte, error) { select {} }
func (nullConn) Close() error                { return nil }

// (b) a TTransfer the service did not answer in time (Ask says busy) is
// dropped at the service by its id, so it cannot hold the upload slot.
func TestTransferTimeoutAbortsAtTheService(t *testing.T) {
	rg := newRig(t)
	svc := &recSvc{ans: map[byte]Result{TTransfer: Busy, TAbort: NotActive}}
	w := &Worker{Conn: nullConn{}, Svc: svc, GrantPub: rg.gpub, Device: device, Link: rg.link, Session: rg.sid,
		Rights: rg.rights, Spent: &SpentIDs{}}
	w.transfer(context.Background(), rg.tr(21, Up, "t.bin", 10).Sign(rg.gpriv), time.Now())
	if string(svc.asked) != string([]byte{TTransfer, TAbort}) || binary.BigEndian.Uint64(svc.abort) != 21 || svc.abort[8] != AbortDelete {
		t.Fatalf("asked %q, abort %v", svc.asked, svc.abort)
	}
}

// ---- by handle, never by a path rebuilt from the folder's string ------------

// The Windows FS (it cannot run here): the only open by path is OpenDir's
// CreateFile; no MoveFileEx, no attribute or find call by path, no path
// built from the folder for an open. This test fails on the branch before
// (winDir.full, MoveFileEx, SetFileAttributes, GetFileAttributes,
// FindFirstFile, CreateFile per operation).
func TestWinFSTakesNoPathAfterOpenDir(t *testing.T) {
	src, err := os.ReadFile("fs_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, bad := range []string{"MoveFileEx", "SetFileAttributes(", "GetFileAttributes(", "FindFirstFile", "DeleteFile(", ".full(", "func (d *winDir) full"} {
		if strings.Contains(s, bad) {
			t.Errorf("fs_windows.go still uses %s", bad)
		}
	}
	if n := strings.Count(s, "windows.CreateFile("); n != 1 {
		t.Errorf("windows.CreateFile appears %d times; only OpenDir may open by path", n)
	}
	// every other open is NtCreateFile relative to a handle
	if !strings.Contains(s, "RootDirectory: root") {
		t.Error("no relative open")
	}
	// the strings built from d.path: Remote's drive letter only (Free
	// asks by the handle)
	if n := strings.Count(s, "UTF16PtrFromString(d.path"); n != 1 {
		t.Errorf("a path built from the folder's string %d times (Remote only)", n)
	}
}

// A second local user swaps the upload's folder for a junction, and plants
// links under the part's and the file's names, AFTER the folder was opened
// and the part made: the rename still lands in the folder that was opened,
// and nothing reaches the attacker's targets (in MemFS).
func TestSwapAfterOpenChangesNothing(t *testing.T) {
	rg := newRig(t)
	fs := rg.fs
	shared := dl + `\shared`
	fs.Mkdir(shared)
	fs.Mkdir(`C:\Users\bob\evil`)
	fs.Put(`C:\Users\bob\evil\payload.exe`, []byte("bob's"))
	h := &helperState{fs: fs}
	data := randBytes(70_000)
	if r := h.openUp(KnownDownloads+`\shared`, "x.txt", uint64(len(data)), 0, false); r != OK {
		t.Fatal(r)
	}
	if _, err := h.upFile.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	// the swap: the folder's path now leads to bob's folder, and links sit
	// under both names
	fs.Aliases[shared] = `C:\Users\bob\evil`
	fs.Aliases[shared+`\x.txt`] = fs.StartF[0] + `\x.txt`
	fs.Aliases[shared+`\x.txt`+PartSuffix] = `C:\Users\bob\evil\payload.exe`
	sum := sha256.Sum256(data)
	if r := h.finish(sum[:], false); r != Exists {
		// the link planted under the file's name makes the name taken: the
		// rename is refused (never followed), nothing moves
		t.Fatalf("finish with a link under the name: %v", r)
	}
	for _, p := range fs.Paths() {
		if strings.Contains(strings.ToLower(p), "startup") {
			t.Fatalf("something reached Startup: %s", p)
		}
	}
	if b, _ := fs.Get(`C:\Users\bob\evil\payload.exe`); string(b) != "bob's" {
		t.Fatal("bob's file was touched")
	}
	noParts(t, fs, "a refused rename")
	// without a link under the final name: the file lands in the folder the
	// handle opened, by its real bytes
	delete(fs.Aliases, shared+`\x.txt`)
	h = &helperState{fs: fs}
	delete(fs.Aliases, shared) // open the real folder again
	if r := h.openUp(KnownDownloads+`\shared`, "y.txt", uint64(len(data)), 0, false); r != OK {
		t.Fatal(r)
	}
	h.upFile.WriteAt(data, 0)
	fs.Aliases[shared] = `C:\Users\bob\evil`
	if r := h.finish(sum[:], false); r != OK {
		t.Fatalf("finish after a swap: %v", r)
	}
	if b, ok := fs.Get(shared + `\y.txt`); !ok || !bytes.Equal(b, data) {
		t.Fatal("the file is not where the folder was opened")
	}
	if fs.Hidden(shared + `\y.txt`) {
		t.Fatal("the final file is still hidden")
	}
	if _, ok := fs.Get(`C:\Users\bob\evil\y.txt`); ok {
		t.Fatal("the file followed the swap")
	}
}

// A download whose name in the folder is a link to the user's private file:
// the technician never receives it.
func TestDownloadNeverFollowsALinkElsewhere(t *testing.T) {
	rg := newRig(t)
	fs := rg.fs
	secret := `C:\Users\anna\AppData\Roaming\keys\id.key`
	fs.Mkdir(`C:\Users\anna\AppData\Roaming\keys`)
	fs.Put(secret, []byte("private"))
	fs.Aliases[dl+`\report.pdf`] = secret
	h := &helperState{fs: fs}
	if r := h.openDown(KnownDownloads, "report.pdf", 7); r != Denied {
		t.Fatalf("a link to another file: %v", r)
	}
	// the check is what refuses it
	fs.NoFinalCheckForTest = true
	h = &helperState{fs: fs}
	if r := h.openDown(KnownDownloads, "report.pdf", 7); r != OK {
		t.Fatalf("mutation control: %v", r)
	}
}

// ---- a name that is another file's 8.3 alias --------------------------------

func TestReplaceRefusesAnotherFilesShortName(t *testing.T) {
	rg := newRig(t)
	fs := rg.fs
	long := dl + `\Report for 2026.pdf`
	fs.Put(long, []byte("the real report"))
	fs.Aliases[dl+`\REPORT~1.PDF`] = long
	fs.ShortNames[strings.ToLower(dl+`\REPORT~1.PDF`)] = true
	data := []byte("the technician's file")
	sum := sha256.Sum256(data)
	for _, replace := range []bool{false, true} {
		h := &helperState{fs: fs}
		r := h.openUp(KnownDownloads, "REPORT~1.PDF", uint64(len(data)), 0, replace)
		if !replace {
			if r != Exists {
				t.Fatalf("without Replace: %v", r)
			}
			continue
		}
		if r != OK {
			t.Fatal(r)
		}
		h.upFile.WriteAt(data, 0)
		if r := h.finish(sum[:], true); r != ExistsUnderAnotherName {
			t.Fatalf("Replace onto another file's 8.3 name: %v", r)
		}
	}
	if b, _ := fs.Get(long); string(b) != "the real report" {
		t.Fatal("the other file was replaced")
	}
	noParts(t, fs, "a refused replace")
	// Replace by the real long name is fine
	h := &helperState{fs: fs}
	if r := h.openUp(KnownDownloads, "Report for 2026.pdf", uint64(len(data)), 0, true); r != OK {
		t.Fatal(r)
	}
	h.upFile.WriteAt(data, 0)
	if r := h.finish(sum[:], true); r != OK {
		t.Fatalf("Replace by its long name: %v", r)
	}
	if b, _ := fs.Get(long); !bytes.Equal(b, data) {
		t.Fatal("not replaced")
	}
}

// A known subfolder that resolves to a share is a network path, also
// for a listing (resolve), not only for an upload.
func TestSubfolderOnAShareIsANetworkPath(t *testing.T) {
	rg := newRig(t)
	rg.fs.Mkdir(`\\evil\share`)
	rg.fs.Mkdir(dl + `\n`)
	rg.fs.Aliases[dl+`\n`] = `\\evil\share`
	h := &helperState{fs: rg.fs}
	if r, _ := h.listing(KnownDownloads + `\n`); r != NetworkPath {
		t.Fatalf("a listing through a junction to a share: %v", r)
	}
	if r := h.openDown(KnownDownloads+`\n`, "a.txt", 1); r != NetworkPath {
		t.Fatalf("a download through it: %v", r)
	}
}
