// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

func unlocked() bool { return true }

// clipRig: a window with the clipboard. open: what Windows says of the lock.
func clipRig(t *testing.T, open func() bool, put func([]uint16) error, get func() ([]uint16, uint32, error)) *supRig {
	t.Helper()
	r := newSupRig(t)
	r.s.Support.Clipboard, r.s.Support.Unlocked = true, open
	r.pl.helper = func(in io.Reader, out io.Writer) { _ = ServeHelper(in, out, put, get) }
	if res := r.give(r.f.Accepted[4], grant.Start); res != input.Applied {
		t.Fatal(res)
	}
	return r
}

// Locked, or not known: no put, no get, and no helper starts. The worker's desktop name plays no part: these
// requests are the ones it let through because the lock screen is on the ordinary desktop.
func TestSupportClipboardIsRefusedOnALockedPC(t *testing.T) {
	for name, open := range map[string]func() bool{"locked or not known": func() bool { return false }, "nobody to ask": nil} {
		r := clipRig(t, open, func([]uint16) error { t.Error("a put"); return nil }, func() ([]uint16, uint32, error) { t.Error("a get"); return nil, 7, nil })
		for _, typ := range []byte{TClipPut, TClipGet} {
			if res, out := r.s.Handle(typ, []byte{0, 65}); res != input.SecureDesktop || out != nil || r.pl.starts != 0 {
				t.Errorf("%s, %c: %v %x, %d helpers", name, typ, res, out, r.pl.starts)
			}
		}
	}
}

// The PC is locked while the helper reads: its text stays in the service. Unlocked again, a get works.
func TestSupportGetThatMeetsALockGivesNoText(t *testing.T) {
	locked := false // the helper's goroutine writes it while Handle waits for that helper
	r := clipRig(t, func() bool { return !locked }, nil, func() ([]uint16, uint32, error) { locked = true; return []uint16{'p', 'w'}, 7, nil })
	if res, out := r.s.Handle(TClipGet, nil); res != input.SecureDesktop || out != nil {
		t.Fatalf("%v %x", res, out)
	}
	locked = false
	r.s.Support.Unlocked = unlocked // the helper locks it at every read
	if res, out := r.s.Handle(TClipGet, nil); res != input.Applied || len(out) != 8 {
		t.Fatalf("after it: %v %x", res, out)
	}
}

// A text that is too long has a word of its own. A managed PC says the clipboard's number with it, for the question that
// follows (xfer/copied.go); the support program has no such question.
func TestATextThatIsTooLongSaysSo(t *testing.T) {
	long := func() ([]uint16, uint32, error) { return nil, 7, ErrClipTooLong }
	r := clipRig(t, unlocked, func([]uint16) error { return ErrClipTooLong }, long)
	res, out := r.s.Handle(TClipGet, nil)
	if res != input.ClipTooLong || byte(res) != 24 || res.String() != "clipboard_too_long" || out != nil {
		t.Errorf("support: %v %x", res, out)
	}
	if res, _ := r.s.Handle(TClipPut, []byte{0, 65}); res != input.ClipFailed {
		t.Errorf("a put: %v", res)
	}
	if res, _ := r.s.Handle(TClipGet, nil); res != input.ClipTooLong || r.pl.starts != 1 {
		t.Errorf("the helper did not live on: %v, %d starts", res, r.pl.starts)
	}
	f := newFx(t)
	f.plat.helper = func(in io.Reader, out io.Writer) { _ = ServeHelper(in, out, nil, long) }
	f.start(t, grant.View|grant.Input|grant.ClipFromPC, "A")
	if res, out := f.srv.Handle(TClipGet, nil); res != input.ClipTooLong || !bytes.Equal(out, []byte{0, 0, 0, 7}) {
		t.Errorf("managed: %v %x", res, out)
	}
}

// The helper is the person's process, so its word counts only where it can be true: too long is said of a get, and
// with nothing behind it. All else is a failure, as on a managed PC.
func TestAHelpersOtherRefusalsAreAFailure(t *testing.T) {
	for _, c := range []struct {
		typ    byte
		answer []byte // the result byte and the body
		want   input.Result
	}{
		{TClipGet, []byte{24}, input.ClipTooLong},
		{TClipGet, []byte{24, 0, 65}, input.ClipFailed},
		{TClipPut, []byte{24}, input.ClipFailed},
		{TClipGet, []byte{byte(input.RightsChanged)}, input.ClipFailed},
		{TClipGet, []byte{0}, input.ClipFailed},
	} {
		r := clipRig(t, unlocked, nil, nil)
		r.pl.helper = func(in io.Reader, out io.Writer) {
			if _, p, err := ReadFrame(in, MaxPayload); err == nil {
				_ = WriteFrame(out, TAnswer, append(append([]byte{}, p[:4]...), c.answer...))
			}
			_, _ = io.Copy(io.Discard, in)
		}
		if res, out := r.s.Handle(c.typ, []byte{0, 65}); res != c.want || len(out) != 0 {
			t.Errorf("%c %x: %v %x, want %v", c.typ, c.answer, res, out, c.want)
		}
	}
}

// EndClipboard: a request that hangs is answered at once, without its text, and nothing starts any more.
func TestEndClipboardFreesThePipeForGood(t *testing.T) {
	for _, typ := range []byte{TClipPut, TClipGet} {
		in, hang := make(chan struct{}), make(chan struct{})
		r := clipRig(t, unlocked, func([]uint16) error { close(in); <-hang; return nil },
			func() ([]uint16, uint32, error) { close(in); <-hang; return []uint16{'x'}, 7, nil })
		type answer struct {
			res input.Result
			out []byte
		}
		got := make(chan answer, 1)
		go func() { res, out := r.s.Handle(typ, []byte{0, 65}); got <- answer{res, out} }()
		<-in
		r.s.EndClipboard()
		select {
		case a := <-got:
			if a.res != input.Stopped || a.out != nil {
				t.Errorf("%c: %v %x", typ, a.res, a.out)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%c: it still waits for the helper", typ)
		}
		close(hang)
		if res, _ := r.s.Handle(typ, []byte{0, 65}); res != input.Stopped || r.pl.starts != 1 {
			t.Errorf("%c: after it: %v, %d helpers", typ, res, r.pl.starts)
		}
	}
}

// slowStart is a platform whose helper takes until go to start.
type slowStart struct {
	*fakePlat
	asked, start chan struct{}
	ended        chan struct{}
}

func (p slowStart) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	close(p.asked)
	<-p.start
	out, in, end, err := p.fakePlat.StartHelper()
	return out, in, func() { end(); close(p.ended) }, err
}

// EndClipboard while the helper is only being started: it is ended and is asked for nothing.
func TestEndClipboardWhileTheHelperStarts(t *testing.T) {
	r := clipRig(t, unlocked, nil, func() ([]uint16, uint32, error) { t.Error("it was asked"); return nil, 7, nil })
	p := slowStart{r.pl, make(chan struct{}), make(chan struct{}), make(chan struct{})}
	r.s.P = p
	got := make(chan input.Result, 1)
	go func() { res, _ := r.s.Handle(TClipGet, nil); got <- res }()
	<-p.asked
	r.s.EndClipboard()
	close(p.start)
	if res := <-got; res != input.Stopped || r.s.help != nil {
		t.Errorf("%v, helper kept %v", res, r.s.help != nil)
	}
	select {
	case <-p.ended:
	case <-time.After(2 * time.Second):
		t.Error("the helper was not ended")
	}
}
