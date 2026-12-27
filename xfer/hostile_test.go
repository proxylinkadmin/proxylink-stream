// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// ---- a hostile relay: the test IS ingest, on the real files connection ----

type pcFrame struct {
	typ byte
	p   []byte
}

func (rg *rig) hostile() chan pcFrame {
	rg.bare = true
	rg.start()
	ch := make(chan pcFrame, 256)
	go func() {
		for {
			typ, p, err := rg.srvConn.Read()
			if err != nil {
				close(ch)
				return
			}
			ch <- pcFrame{typ, p}
		}
	}()
	if err := rg.srvConn.Write(FHello, rg.sid[:]); err != nil {
		rg.t.Fatal(err)
	}
	return ch
}

func expectEnd(t *testing.T, ch chan pcFrame, want Result) pcFrame {
	t.Helper()
	tm := time.After(5 * time.Second)
	for {
		select {
		case f, ok := <-ch:
			if !ok {
				t.Fatal("the connection ended")
			}
			if f.typ == FEnd {
				if Result(f.p[8]) != want {
					t.Fatalf("end: %v, want %v", Result(f.p[8]), want)
				}
				return f
			}
		case <-tm:
			t.Fatalf("no end (want %v)", want)
		}
	}
}

func expectAck(t *testing.T, ch chan pcFrame) uint64 {
	t.Helper()
	tm := time.After(5 * time.Second)
	for {
		select {
		case f := <-ch:
			if f.typ == FAck {
				return binary.BigEndian.Uint64(f.p[8:])
			}
			if f.typ == FEnd {
				t.Fatalf("ended %v instead of an ack", Result(f.p[8]))
			}
		case <-tm:
			t.Fatal("no ack")
		}
	}
}

func (rg *rig) tr(id uint64, dir byte, name string, size uint64) Transfer {
	return Transfer{Device: device, Link: rg.link, Session: rg.sid, ID: id, Dir: dir, Folder: KnownDownloads, Name: name, Size: size, Cap: MaxCap}
}

func dataFrame(id, off uint64, b []byte) []byte {
	return append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), off), b...)
}

// No row, no file: every transfer a compromised ingest can make without the
// authorise step's key is refused by the worker, and by the service when
// the worker is bypassed too. Nothing is opened on the PC.
func TestForgedTransfersOpenNothing(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	rg := newRig(t)
	ch := rg.hostile()
	other := rg.sid
	other[0] ^= 1
	cases := []struct {
		name string
		wire func() []byte
		want Result
	}{
		{"signed by another key", func() []byte { return rg.tr(101, Up, "a.exe", 10).Sign(otherKey) }, BadAuth},
		{"garbage", func() []byte { return randBytes(200) }, BadFrame},
		{"one byte changed", func() []byte { w := rg.tr(102, Up, "a.exe", 10).Sign(rg.gpriv); w[40] ^= 1; return w }, BadAuth},
		{"other session", func() []byte { x := rg.tr(103, Up, "a.exe", 10); x.Session = other; return x.Sign(rg.gpriv) }, NotThis},
		{"other device", func() []byte { x := rg.tr(104, Up, "a.exe", 10); x.Device = "pc-other"; return x.Sign(rg.gpriv) }, NotThis},
		{"other link", func() []byte { x := rg.tr(105, Up, "a.exe", 10); x.Link++; return x.Sign(rg.gpriv) }, NotThis},
		{"cap over the build's", func() []byte { x := rg.tr(106, Up, "a.exe", 10); x.Cap = MaxCap + 1; return x.Sign(rg.gpriv) }, Fields},
		{"size over cap", func() []byte { x := rg.tr(107, Up, "a.exe", 10); x.Cap = 5; return x.Sign(rg.gpriv) }, Fields},
		{"offset without the transfer it resumes", func() []byte { x := rg.tr(108, Up, "a.exe", 10); x.Offset = 4; return x.Sign(rg.gpriv) }, Fields},
		{"download that replaces", func() []byte { x := rg.tr(109, Down, "a.exe", 10); x.Replace = true; return x.Sign(rg.gpriv) }, Fields},
		{"direction mark in the name", func() []byte { return rg.tr(110, Up, "invoice\u202efdp.exe", 10).Sign(rg.gpriv) }, Fields},
		{"alternate data stream", func() []byte { return rg.tr(111, Up, "a.txt:Zone.Identifier", 10).Sign(rg.gpriv) }, Fields},
		{"network folder", func() []byte { x := rg.tr(112, Up, "a.exe", 10); x.Folder = `\\evil\share`; return x.Sign(rg.gpriv) }, Fields},
		{"device path", func() []byte { x := rg.tr(113, Up, "a.exe", 10); x.Folder = `\\?\C:\Windows`; return x.Sign(rg.gpriv) }, Fields},
		{"id zero", func() []byte { return rg.tr(0, Up, "a.exe", 10).Sign(rg.gpriv) }, Fields},
	}
	for _, c := range cases {
		rg.srvConn.Write(FTransfer, c.wire())
		f := expectEnd(t, ch, c.want)
		_ = f
		// the same bytes straight to the service (a compromised worker)
		if r, _ := rg.svc.Handle(TTransfer, c.wire()); r != c.want {
			t.Errorf("%s: the service said %v, want %v", c.name, r, c.want)
		}
	}
	if rg.svc.Counts.HelperStarts != 0 {
		t.Fatalf("the helper was started %d times for forged transfers", rg.svc.Counts.HelperStarts)
	}
	if p := rg.fs.Paths(); len(p) != 0 {
		t.Fatalf("files on the PC: %v", p)
	}
}

// The authorise step's real signature, replayed: refused (one use per id in
// a session), at the worker and at the service.
func TestReplayedTransferRefused(t *testing.T) {
	rg := newRig(t)
	ch := rg.hostile()
	data := randBytes(1000)
	w := rg.tr(7, Up, "r.txt", uint64(len(data))).Sign(rg.gpriv)
	rg.srvConn.Write(FTransfer, w)
	expectAck(t, ch)
	rg.srvConn.Write(FData, dataFrame(7, 0, data))
	expectAck(t, ch)
	sum := sha256.Sum256(data)
	rg.srvConn.Write(FCommit, Commit{Session: rg.sid, ID: 7, Size: 1000, SHA256: sum}.Sign(rg.gpriv))
	expectEnd(t, ch, OK)
	rg.srvConn.Write(FTransfer, w)
	expectEnd(t, ch, Replayed)
	if r, _ := rg.svc.Handle(TTransfer, w); r != Replayed {
		t.Fatalf("the service took a replay: %v", r)
	}
}

// A compromised edge or ingest that changes the bytes cannot get the file
// renamed: the commit is the server's signature over the page's hash; the
// service's own hash of what it passed and the helper's on-disk hash differ.
func TestHostileRelayChangesTheBytes(t *testing.T) {
	rg := newRig(t)
	ch := rg.hostile()
	data := randBytes(70_000)
	rg.srvConn.Write(FTransfer, rg.tr(9, Up, "tool.zip", uint64(len(data))).Sign(rg.gpriv))
	expectAck(t, ch)
	evil := append([]byte{}, data...)
	evil[50_000] ^= 0xff
	for off := 0; off < len(evil); off += DataMsg {
		end := min(off+DataMsg, len(evil))
		rg.srvConn.Write(FData, dataFrame(9, uint64(off), evil[off:end]))
	}
	expectAck(t, ch)
	// it cannot sign a commit over its own bytes: a forged one is ignored
	evilSum := sha256.Sum256(evil)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	rg.srvConn.Write(FCommit, Commit{Session: rg.sid, ID: 9, Size: uint64(len(evil)), SHA256: evilSum}.Sign(otherKey))
	// the real commit (the page's hash, the server's signature)
	rg.srvConn.Write(FCommit, Commit{Session: rg.sid, ID: 9, Size: uint64(len(data)), SHA256: sha256.Sum256(data)}.Sign(rg.gpriv))
	expectEnd(t, ch, Differs)
	if p := rg.fs.Paths(); len(p) != 0 {
		t.Fatalf("files left on the PC: %v", p)
	}
}

// A byte past the declared size ends the transfer (counted by the worker,
// again by the service) and deletes the part.
func TestBytesPastTheDeclaredSize(t *testing.T) {
	rg := newRig(t)
	ch := rg.hostile()
	rg.srvConn.Write(FTransfer, rg.tr(11, Up, "small.txt", 100).Sign(rg.gpriv))
	expectAck(t, ch)
	rg.srvConn.Write(FData, dataFrame(11, 0, randBytes(101)))
	expectEnd(t, ch, TooBig)
	time.Sleep(50 * time.Millisecond)
	if p := rg.fs.Paths(); len(p) != 0 {
		t.Fatalf("files left: %v", p)
	}
	// and at the service when the worker is bypassed
	rg2 := newRig(t)
	rg2.start()
	if r, _ := rg2.svc.Handle(TTransfer, rg2.tr(12, Up, "s.txt", 100).Sign(rg2.gpriv)); r != OK {
		t.Fatal(r)
	}
	if r, _ := rg2.svc.Handle(TWrite, dataFrame(12, 0, randBytes(101))); r != TooBig {
		t.Fatalf("the service wrote past the declared size: %v", r)
	}
	if r, _ := rg2.svc.Handle(TWrite, dataFrame(12, 0, randBytes(10))); r != NotActive {
		t.Fatalf("the transfer went on: %v", r)
	}
}

// A grant without files: nothing is opened, whatever is signed.
func TestNoFilesRightOpensNothing(t *testing.T) {
	rg := newRig(t)
	rg.rights = grant.View | grant.Input
	ch := rg.hostile()
	rg.srvConn.Write(FTransfer, rg.tr(5, Up, "a.txt", 10).Sign(rg.gpriv))
	expectEnd(t, ch, NoRight)
	rg.worker.Rights = grant.View | grant.Files // a compromised worker: the service still says no
	if r, _ := rg.svc.Handle(TTransfer, rg.tr(6, Up, "a.txt", 10).Sign(rg.gpriv)); r != NoRight {
		t.Fatalf("service: %v", r)
	}
	// Files without input is NO files right while
	// grant.FilesWithoutInput is off, at the service too
	rg.rights = grant.View | grant.Files
	if r, _ := rg.svc.Handle(TTransfer, rg.tr(7, Up, "a.txt", 10).Sign(rg.gpriv)); r != NoRight {
		t.Fatalf("files without input: %v", r)
	}
	rg.setLive(false)
	rg.rights = grant.View | grant.Input | grant.Files
	if r, _ := rg.svc.Handle(TTransfer, rg.tr(8, Up, "a.txt", 10).Sign(rg.gpriv)); r != Expired {
		t.Fatalf("an expired grant: %v", r)
	}
	if rg.svc.Counts.HelperStarts != 0 || len(rg.fs.Paths()) != 0 {
		t.Fatal("something was opened")
	}
}

// ---- the hostile helper (the user owns that process) ------------------------

func TestHostileHelperCannotHoldOrFeedTheService(t *testing.T) {
	modes := map[string]func(r io.Reader, w io.Writer){
		// answers before it was asked (an unasked frame)
		"unasked": func(r io.Reader, w io.Writer) {
			writePipe(w, TAnswer, append([]byte{0, 0, 0, 1, byte(OK)}, []byte("hello technician")...))
			readPipe(r, MaxPipe)
		},
		// answers with a guessed id
		"guessed id": func(r io.Reader, w io.Writer) {
			readPipe(r, MaxPipe)
			writePipe(w, TAnswer, []byte{0, 0, 0, 2, byte(OK)})
		},
		// a result byte outside the list
		"bad result": func(r io.Reader, w io.Writer) {
			_, p, _ := readPipe(r, MaxPipe)
			writePipe(w, TAnswer, append(p[:4:4], 250))
		},
		// a body where none was asked (an open answers with nothing)
		"over budget": func(r io.Reader, w io.Writer) {
			_, p, _ := readPipe(r, MaxPipe)
			writePipe(w, TAnswer, append(append(p[:4:4], byte(OK)), randBytes(64)...))
		},
		// floods after a proper answer
		"flood": func(r io.Reader, w io.Writer) {
			_, p, _ := readPipe(r, MaxPipe)
			writePipe(w, TAnswer, append(p[:4:4], byte(OK)))
			for {
				if writePipe(w, TAnswer, append(p[:4:4], byte(OK))) != nil {
					return
				}
			}
		},
		// never reads its stdin
		"never reads": func(r io.Reader, w io.Writer) {
			time.Sleep(5 * time.Second)
		},
		// reads and never answers
		"silent": func(r io.Reader, w io.Writer) {
			readPipe(r, MaxPipe)
			time.Sleep(5 * time.Second)
		},
		// announces a frame of 2^31 bytes
		"huge length": func(r io.Reader, w io.Writer) {
			readPipe(r, MaxPipe)
			w.Write([]byte{TAnswer, 0x80, 0, 0, 0})
		},
		// dies
		"dies": func(r io.Reader, w io.Writer) {},
	}
	for name, mode := range modes {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.helperFn = func(r io.Reader, w io.Writer) { mode(r, w) }
			rg.start()
			begin := time.Now()
			r, _ := rg.svc.Handle(TTransfer, rg.tr(1, Up, "a.txt", 10).Sign(rg.gpriv))
			if name == "flood" {
				// it answered the open properly; its flood is stale by the
				// next request (another random id): that ends it
				if r != OK {
					t.Fatalf("flood open: %v", r)
				}
				if r, _ := rg.svc.Handle(TWrite, dataFrame(1, 0, []byte("0123456789"))); r != HelperFailed {
					t.Fatalf("flood write: %v", r)
				}
				if rg.svc.Counts.HelperKilled == 0 {
					t.Fatal("the flooding helper was not ended")
				}
				return
			}
			if r != HelperFailed {
				t.Fatalf("first: %v", r)
			}
			if d := time.Since(begin); d > 2*time.Second {
				t.Fatalf("the hostile helper held the service %s", d)
			}
			if rg.svc.Counts.HelperKilled == 0 {
				t.Fatal("the helper was not ended")
			}
			// at most one restart, never a loop. A helper that is only slow
			// (silent) gives its start back, at most MaxSlowRestarts times.
			want := uint64(2)
			if name == "silent" {
				want += MaxSlowRestarts
			}
			for i := uint64(2); i <= want+1; i++ {
				r, _ = rg.svc.Handle(TTransfer, rg.tr(i, Up, fmt.Sprintf("b%d.txt", i), 10).Sign(rg.gpriv))
			}
			if r != HelperFailed || rg.svc.Counts.HelperStarts != want {
				t.Fatalf("last: %v, %d starts, want %d", r, rg.svc.Counts.HelperStarts, want)
			}
			// the service still answers what needs no helper
			if r, _ := rg.svc.Handle(TTransfer, randBytes(50)); r != BadFrame {
				t.Fatalf("after: %v", r)
			}
			if len(rg.fs.Paths()) != 0 {
				t.Fatal("files written")
			}
		})
	}
}

// A stalled or flooding helper never touches the session's other
// work. In the worker the files loop is its own goroutine; here a 30 fps
// "picture" ticker on another goroutine is measured while a helper floods
// and while one stalls, and the worker survives both.
func TestHelperStallOrFloodDoesNotTouchThePicture(t *testing.T) {
	for _, flood := range []bool{false, true} {
		rg := newRig(t)
		rg.helperFn = func(r io.Reader, w io.Writer) {
			_, p, err := readPipe(r, MaxPipe)
			if err != nil {
				return
			}
			if !flood {
				time.Sleep(3 * time.Second)
				return
			}
			for writePipe(w, TAnswer, append(p[:4:4], byte(OK))) == nil {
			}
		}
		rg.start()
		stop := make(chan struct{})
		late := make(chan time.Duration, 1)
		go func() {
			var worst time.Duration
			next := time.Now().Add(33 * time.Millisecond)
			for {
				select {
				case <-stop:
					late <- worst
					return
				case <-time.After(time.Until(next)):
				}
				if l := time.Since(next); l > worst {
					worst = l
				}
				next = next.Add(33 * time.Millisecond)
			}
		}()
		_, r := rg.upload(randBytes(100), upOpts{folder: KnownDownloads, name: "x.txt"})
		close(stop)
		w := <-late
		if r != HelperFailed {
			t.Fatalf("flood=%v: %v", flood, r)
		}
		if w > 50*time.Millisecond {
			t.Fatalf("flood=%v: the picture ticker was %s late", flood, w)
		}
		select {
		case err := <-rg.wdone:
			t.Fatalf("the worker ended: %v", err)
		default:
		}
		t.Logf("flood=%v: worst picture tick lateness %s", flood, w)
	}
}

func TestHelperAnswerLengthMustBeExact(t *testing.T) {
	// a download read must come back exactly as long as asked
	rg := newRig(t)
	data := randBytes(40_000)
	rg.fs.Put(dl+`\d.bin`, data)
	calls := 0
	rg.helperFn = func(r io.Reader, w io.Writer) {
		h := &helperState{fs: rg.fs}
		for {
			typ, p, err := readPipe(r, MaxPipe)
			if err != nil {
				return
			}
			res, body := h.do(typ, p[4:])
			if typ == HRead {
				calls++
				if calls == 2 {
					body = body[:len(body)-1] // one byte short
				}
			}
			writePipe(w, TAnswer, append(append(append([]byte{}, p[:4]...), byte(res)), body...))
		}
	}
	rg.start()
	_, r, got := rg.download(KnownDownloads, "d.bin", uint64(len(data)))
	if r != HelperFailed || len(got) > DataMsg {
		t.Fatalf("%v, %d bytes reached the page", r, len(got))
	}
}

var _ = bytes.Equal
