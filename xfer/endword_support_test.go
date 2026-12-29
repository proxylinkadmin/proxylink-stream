// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// everyRequest: what a worker can still ask for the window h.v, by its name: the open upload up and download
// down go on, and something new begins.
func (h *host) everyRequest(up, down uint64) map[string]func() Result {
	h.mu.Lock()
	v := h.v
	h.mu.Unlock()
	do := func(typ byte, p []byte) Result { r, _ := h.svc.Handle(typ, p); return r }
	signed := func(dir byte, name string) Transfer {
		h.ids++
		return Transfer{Device: device, Link: v.Link, Session: v.Session, ID: h.ids, Dir: dir, Folder: KnownDownloads, Name: name, Size: 4, Cap: MaxCap}
	}
	return map[string]func() Result{
		"write":  func() Result { return h.write(up, len(middle), middle) },
		"commit": func() Result { return h.commit(up, append(append([]byte{}, middle...), middle...)) },
		"read": func() Result {
			return do(TRead, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, down), 0), 4))
		},
		"the download's end": func() Result { return do(TEndDown, binary.BigEndian.AppendUint64(nil, down)) },
		"list":               func() Result { return do(TList, []byte(KnownDownloads)) },
		"upload":             func() Result { return do(TTransfer, signed(Up, "n.bin").Sign(h.gpriv)) },
		"download":           func() Result { return do(TTransfer, signed(Down, "d.bin").Sign(h.gpriv)) },
		"new folder": func() Result {
			t := signed(MakeFolder, "New")
			t.Size, t.Cap = 0, 0
			return do(TMkdir, sentAs(TMkdir, t.Sign(h.gpriv)))
		},
		"delete": func() Result {
			t := ask(h.fs, Delete, draft)
			h.ids++
			t.ID, t.Link, t.Session = h.ids, v.Link, v.Session
			return do(TAct, sentAs(TAct, t.Sign(h.gpriv)))
		},
	}
}

// both: an upload and a download are open.
func (h *host) both(t *testing.T) (up, down uint64) {
	t.Helper()
	h.fs.Put(draft, []byte("the draft"))
	h.fs.Put(dl+`\d.bin`, []byte("four"))
	up = h.begun(t)
	h.ids++
	tr := Transfer{Device: device, Link: h.v.Link, Session: h.v.Session, ID: h.ids, Dir: Down, Folder: KnownDownloads, Name: "d.bin", Size: 4, Cap: MaxCap}
	if r, _ := h.svc.Handle(TTransfer, tr.Sign(h.gpriv)); r != OK {
		t.Fatalf("the download: %v", r)
	}
	return up, h.ids
}

// A window that ended, or whose service is ending, has one word for whatever its worker still asks. The right
// was not taken away, so it is never no_right.
func TestTheWordOfAWindowThatEnded(t *testing.T) {
	for how, end := range map[string]func(h *host){
		"the service ends": func(h *host) { h.svc.Shut() },
		"the service ended": func(h *host) {
			h.svc.Shut()
			h.svc.Close(EndsWait)
		},
		"no window is registered":           func(h *host) { h.set(func() { h.there = false }) },
		"no window is registered, all done": func(h *host) { h.set(func() { h.there = false }); h.svc.EndWindow() },
	} {
		h := newHost(t)
		up, down := h.both(t)
		end(h)
		for what, ask := range h.everyRequest(up, down) {
			if r := ask(); r != SessionEnded {
				t.Errorf("%s: %s: %v", how, what, r)
			}
		}
		if _, ok := h.fs.Get(draft); !ok || h.fs.Has(dl+`\New`) {
			t.Errorf("%s: something was done", how)
		}
	}
}

// no_right is said of a window that lives and has no files right, and of nothing else.
func TestNoRightIsForAWindowThatLives(t *testing.T) {
	h := newHost(t)
	up, down := h.both(t)
	h.set(func() { h.v.Rights = grant.View | grant.Input })
	for what, ask := range h.everyRequest(up, down) {
		if r := ask(); r != NoRight {
			t.Errorf("%s: %v", what, r)
		}
	}
}

// An id that acted is replayed after the end too; one that is new gets the word of the end.
func TestAnIDIsRememberedAfterTheEnd(t *testing.T) {
	h := newHost(t)
	tr := func(id uint64, name string) []byte {
		return Transfer{Device: device, Link: h.v.Link, Session: h.v.Session, ID: id, Dir: MakeFolder, Folder: KnownDownloads, Name: name}.Sign(h.gpriv)
	}
	acted, fresh := tr(820, "a"), tr(821, "b")
	if r, _ := h.svc.Handle(TTransfer, acted); r != OK {
		t.Fatal(r)
	}
	h.svc.End(true)
	if r, _ := h.svc.Handle(TTransfer, acted); r != Replayed { // the window is still seen by a request that raced its end
		t.Errorf("after End: %v", r)
	}
	h.set(func() { h.there = false })
	h.svc.End(true)
	for _, c := range []struct {
		p    []byte
		want Result
	}{{acted, Replayed}, {fresh, SessionEnded}, {fresh, Replayed}} {
		if r, _ := h.svc.Handle(TTransfer, c.p); r != c.want {
			t.Errorf("without a window: %v, want %v", r, c.want)
		}
	}
}

// The end comes while the helper has the request: the end takes the helper away, and that is not the helper's
// fault. A file that was being given its name may have it: then nobody knows, as before.
func TestTheEndInTheMiddleOfARequest(t *testing.T) {
	for at, want := range map[string]Result{"data": SessionEnded, "rename": HelperFailed} {
		h := newHost(t)
		h.svc.HelperWait = 5 * time.Second
		id := h.begun(t)
		if at == "rename" {
			if r := h.write(id, len(middle), middle); r != OK {
				t.Fatal(r)
			}
		}
		in, hang := make(chan struct{}), make(chan struct{})
		h.procs[0].stepNow(func(name string, _ *procFS) error {
			if name == at {
				close(in)
				<-hang
				return errKilled
			}
			return nil
		})
		said := make(chan Result, 1)
		go func() {
			if at == "data" {
				said <- h.write(id, len(middle), middle)
			} else {
				said <- h.commit(id, append(append([]byte{}, middle...), middle...))
			}
		}()
		<-in
		h.ends(t)
		if r := <-said; r != want {
			t.Errorf("%s: %v, want %v", at, r, want)
		}
		close(hang)
		h.clean(t, at)
	}
}

// Blocks that come one after the other while the window ends: each arrives or gets the word of the end.
func TestBlocksBesideTheEnd(t *testing.T) {
	block := middle[:16]
	for i := 0; i < 300; i++ {
		h := newHost(t)
		id, r := h.open("a.bin", 1<<20, false)
		if r != OK {
			t.Fatal(r)
		}
		said := make(chan Result, 1)
		go func() {
			for off := 0; ; off += len(block) {
				if r := h.write(id, off, block); r != OK {
					said <- r
					return
				}
			}
		}()
		time.Sleep(time.Duration(i%20) * 50 * time.Microsecond)
		if i%2 == 0 {
			h.svc.Close(EndsWait)
		} else {
			h.set(func() { h.there = false })
			h.svc.EndWindow()
		}
		if r := <-said; r != SessionEnded {
			t.Fatalf("try %d: %v", i, r)
		}
		h.killAll()
	}
}

// The process of a rename or a delete cannot be started any more because the service ends: nothing was handed over.
func TestAnActionThatCannotStartAtTheEnd(t *testing.T) {
	for _, err := range []error{ErrNoUser, errEnded} {
		h := newHost(t)
		h.fs.Put(draft, []byte("the draft"))
		h.svc.Handle(TList, []byte(KnownDocuments))
		h.svc.StartActor = func(string) (io.ReadCloser, io.WriteCloser, func(), error) {
			h.svc.Shut()
			return nil, nil, nil, err
		}
		if r := h.everyRequest(0, 0)["delete"](); r != SessionEnded {
			t.Errorf("%v: %v", err, r)
		}
	}
}
