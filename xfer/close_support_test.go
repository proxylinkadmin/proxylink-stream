// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"io"
	"testing"
	"time"
)

// EndWindow is called late and from another goroutine: it ends the window that is over and never the one
// that is open.
func TestEndWindowKnowsWhichOneEnded(t *testing.T) {
	h := newHost(t)
	id := h.begun(t)
	h.svc.EndWindow() // the window is still registered
	if r := h.write(id, len(middle), middle); r != OK {
		t.Fatalf("the open window was ended: %v", r)
	}
	h.window(9) // the next one is there before the word of the end is
	h.svc.EndWindow()
	h.clean(t, "the old window")
	id, r := h.open("b.bin", len(middle), false)
	if r != OK {
		t.Fatalf("the new window: %v", r)
	}
	h.svc.EndWindow()
	h.svc.EndWindow()
	if r := h.write(id, 0, middle); r != OK {
		t.Fatalf("the new window was ended: %v", r)
	}
	if r := h.commit(id, middle); r != OK {
		t.Fatalf("the new window's file: %v", r)
	}
	h.set(func() { h.there = false })
	h.svc.EndWindow()
	h.svc.EndWindow()
	h.clean(t, "both")
}

// After Shut nothing is asked and nothing started, in this window or a new one, and Close leaves nothing.
func TestNothingBeginsAfterShut(t *testing.T) {
	h := newHost(t)
	id := h.begun(t)
	h.fs.Put(draft, []byte("the draft"))
	h.svc.Shut()
	n := h.started()
	for i := 0; i < 2; i++ {
		if r := h.write(id, len(middle), middle); r == OK {
			t.Error("a block was written")
		}
		if _, r := h.open("later.bin", 10, false); r == OK {
			t.Error("an upload began")
		}
		if r, _ := h.svc.Handle(TList, []byte(KnownDocuments)); r == OK {
			t.Error("a folder was listed")
		}
		tr := ask(h.fs, Delete, draft)
		tr.ID, tr.Link, tr.Session = 900+uint64(i), h.v.Link, h.v.Session
		if r, _ := h.svc.Handle(TAct, sentAs(TAct, tr.Sign(h.gpriv))); r == OK {
			t.Error("a file was deleted")
		}
		h.window(9)
	}
	if h.started() != n {
		t.Error("a helper was started")
	}
	if h.svc.Close(EndsWait) {
		t.Error("Close says that a rename or a delete ran")
	}
	h.clean(t, "the end")
	h.svc.End(true) // the worker's pipe closes a moment later
	h.svc.EndWindow()
	if _, ok := h.fs.Get(draft); !ok {
		t.Error("the draft is gone")
	}
}

// Close and a delete that was handed over: one that finishes within the limit is answered with what it did,
// one that does not is not known, and Close is back at its limit.
func TestCloseAndARunningDelete(t *testing.T) {
	for _, hangs := range []bool{false, true} {
		h := newHost(t)
		h.fs.Put(dl+`\a.bin`, old)
		if r := h.whole("first.bin", first); r != OK { // an upload that is open and a delete exclude each other
			t.Fatal(r)
		}
		h.fs.Put(draft, []byte("the draft"))
		began, goOn := make(chan struct{}), make(chan struct{})
		h.fs.Act.Shell = func(item string, _ time.Duration) CallerEnd {
			close(began)
			<-goOn
			return h.fs.ShellDelete(item)
		}
		toS, w := io.Pipe()
		r, fromS := io.Pipe()
		served := make(chan struct{})
		go func() { h.svc.Serve(toS, fromS); close(served) }()
		cl := NewClient(r, w)
		tr := ask(h.fs, Delete, draft)
		tr.ID, tr.Link, tr.Session = 900, h.v.Link, h.v.Session
		said := make(chan Result, 1)
		go func() { said <- cl.act(sentAs(TAct, tr.Sign(h.gpriv))) }()
		select {
		case <-began:
		case r := <-said:
			t.Fatalf("it did not begin: %v", r)
		}
		if !hangs {
			time.AfterFunc(300*time.Millisecond, func() { close(goOn) })
		}
		const most = time.Second
		t0 := time.Now()
		if !h.svc.Close(most) {
			t.Error("Close does not say that a delete ran")
		}
		d := time.Since(t0)
		if d > most+200*time.Millisecond || hangs != (d >= most) || d < 250*time.Millisecond {
			t.Errorf("hangs %v: Close took %v", hangs, d)
		}
		want := OK
		if hangs {
			want = HelperFailed
		}
		select {
		case r := <-said:
			if r != want {
				t.Errorf("hangs %v: %v, want %v", hangs, r, want)
			}
		case <-time.After(time.Second):
			t.Errorf("hangs %v: no answer", hangs)
		}
		h.clean(t, "the end")
		if hangs {
			close(goOn)
		}
		w.Close()
		<-served
	}
}

// pipe: one worker's files pipe, and a way to send a request into it and to close it.
func (h *host) pipe(t *testing.T) (ask func(typ byte, p []byte) Result, closed func()) {
	t.Helper()
	toS, w := io.Pipe()
	r, fromS := io.Pipe()
	served := make(chan struct{})
	go func() { h.svc.Serve(toS, fromS); close(served) }()
	return func(typ byte, p []byte) Result {
			t.Helper()
			if err := writePipe(w, typ, append([]byte{0, 0, 0, 1}, p...)); err != nil {
				t.Fatal(err)
			}
			_, a, err := readPipe(r, MaxPipe)
			if err != nil {
				t.Fatal(err)
			}
			return Result(a[4])
		}, func() {
			t.Helper()
			w.Close()
			select {
			case <-served:
			case <-time.After(5 * time.Second):
				t.Fatal("Serve hangs")
			}
		}
}

// An old worker's pipe is noticed as closed only when the next worker's window already uploads: that upload
// goes on, also when the old pipe still held a request.
func TestAnOldPipesEndLeavesTheNewWindowAlone(t *testing.T) {
	for _, late := range []bool{false, true} {
		h := newHost(t)
		oldAsk, oldClosed := h.pipe(t)
		if r := oldAsk(TList, []byte(KnownDownloads)); r != OK {
			t.Fatal(r)
		}
		h.begun(t)
		h.window(9)
		h.svc.EndWindow()
		_, newClosed := h.pipe(t)
		id, r := h.open("b.bin", 2*len(middle), false)
		if r != OK {
			t.Fatal(r)
		}
		if r := h.write(id, 0, middle); r != OK {
			t.Fatal(r)
		}
		if late {
			oldAsk(TList, []byte(KnownDownloads))
		}
		oldClosed()
		if r := h.write(id, len(middle), middle); r != OK {
			t.Errorf("late %v: the new window's upload was ended by the old worker's pipe: %v", late, r)
		}
		if r := h.commit(id, append(append([]byte{}, middle...), middle...)); r != OK {
			t.Errorf("late %v: %v", late, r)
		}
		newClosed()
	}
}

// Only the files pipe breaks, and the window lives on: its unfinished upload is deleted all the same.
func TestAPipesEndDeletesInAWindowThatLives(t *testing.T) {
	h := newHost(t)
	ask, closed := h.pipe(t)
	if r := ask(TList, []byte(KnownDownloads)); r != OK {
		t.Fatal(r)
	}
	id := h.begun(t)
	closed()
	h.clean(t, "after the pipe")
	if r := h.write(id, len(middle), middle); r != NotActive && r != SessionEnded {
		t.Errorf("the upload goes on: %v", r)
	}
}
