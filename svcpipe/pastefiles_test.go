// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

type pasteCall struct {
	session     [16]byte
	what        byte
	paste, many uint32
}

type pasteSpy struct {
	mu    sync.Mutex
	calls []pasteCall
	ended [][16]byte
	files int // OnSessionEnd
	res   input.Result
}

func (p *pasteSpy) on(s *Server) {
	s.OnClipFiles = func(session [16]byte, what byte, paste, count uint32) input.Result {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.calls = append(p.calls, pasteCall{session, what, paste, count})
		return p.res
	}
	s.OnPersonEnd = func(session [16]byte) { p.mu.Lock(); p.ended = append(p.ended, session); p.mu.Unlock() }
	s.OnSessionEnd = func(bool) { p.mu.Lock(); p.files++; p.mu.Unlock() }
}

func TestPasteFilesAtTheService(t *testing.T) {
	body := clipFilesBody(1, 7, 3)
	for rights, want := range map[string]input.Result{all4: input.Applied, "screen,input,clipboard": input.NoRight, "screen,input,files": input.NoRight, "screen": input.NoRight} {
		r, spy := newCrowd(t), &pasteSpy{res: input.Applied}
		spy.on(r.s)
		a := r.soul(0, "Nikos P.", rights)
		r.in(a)
		r.want(rights, first(a.do(TClipFiles, body)), want)
		if want != input.Applied {
			r.want("asked of the files gate", len(spy.calls), 0)
			continue
		}
		r.want("asked of the files gate", spy.calls, []pasteCall{{r.s.session, 1, 7, 3}})
		r.want("the notice opens again", r.pl.nudges, 1)
		r.want("a short body", first(a.do(TClipFiles, body[:8])), input.BadBody)
		spy.res = input.ClipGone
		r.want("its word is passed on", first(a.do(TClipFiles, body)), input.ClipGone)
		r.s.OnClipFiles = nil
		r.want("a program without it", first(a.do(TClipFiles, body)), input.NotInThisBuild)
	}
}

// With several people: each for their own session, whoever has Files; and giving Files away is no end.
func TestSeatsPasteFiles(t *testing.T) {
	r, spy := newCrowd(t), &pasteSpy{res: input.Applied}
	spy.on(r.s)
	a, b, g := r.soul(0, "Nikos P.", all4), r.soul(1, "Maria K.", all4), r.soul(2, "Camera service", "screen,input,guest")
	r.in(a, b, g)
	sa, sb := r.s.session, r.s.seatOf(1).session
	r.want("B", first(b.do(TClipFiles, clipFilesBody(2, 1, 1))), input.Applied)
	r.want("a guest", first(g.do(TClipFiles, clipFilesBody(2, 1, 1))), input.NoRight)
	r.want("nobody there", first(r.soul(9, "X", all4).do(TClipFiles, clipFilesBody(2, 1, 1))), input.NoRight)
	r.want("whose", spy.calls, []pasteCall{{sb, 2, 1, 1}})
	a.files(false)
	r.want("A gave Files away", []int{spy.files, len(spy.ended)}, []int{1, 0})
	b.files(true)
	b.end(false)
	r.want("B left", spy.ended, [][16]byte{sb})
	a.end(false)
	r.want("A left, the guest is still there", spy.ended, [][16]byte{sb, sa})
	r.s.endSession(false)
	r.want("the guest's own, with the rest", len(spy.ended), 3)
	r.s.endSession(false)
	r.want("said once", len(spy.ended), 3)
}

// A guest's grant may name both rights (0.1.4): it is still no paste, and the notice does not say one.
func TestAGuestNeverPastesFiles(t *testing.T) {
	all := grant.View | grant.Input | grant.ClipToPC | grant.Files
	if !mayPaste(all) || mayPaste(all|grant.Guest) || mayPaste(all&^grant.Files) || mayPaste(all&^grant.ClipToPC) {
		t.Error("who may")
	}
	if got := NoticeText("Anna", all|grant.Guest, "en"); strings.Contains(got, "pictures") {
		t.Error(got)
	}
	if got := canEN(all | grant.Guest); strings.Contains(got, "pictures") {
		t.Error(got)
	}
	for _, many := range []bool{false, true} {
		if got := canEL(all|grant.Guest, many); strings.Contains(got, "εικόνες") {
			t.Error(got)
		}
	}
}

// It has the clipboard's lane and a wait of its own: the PC may have to unpack a large picture.
func TestPasteFilesWaitsLongerThanTheRest(t *testing.T) {
	if !isClip(TClipFiles, nil) || !isClip(TSeat, []byte{0, 1, TClipFiles}) || isClip(TSeat, []byte{0, 1}) || isClip(TRenew, nil) {
		t.Error("the lane")
	}
	if ClipFilesWait <= AnswerWait {
		t.Error("the wait")
	}
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	c := NewClient(fromR, toW)
	c.Apart = true
	go func() {
		_, p, _ := ReadFrame(toR, MaxPayload)
		time.Sleep(50 * time.Millisecond)
		WriteFrame(fromW, TAnswer, append(append([]byte{}, p[:4]...), byte(input.ClipGone)))
	}()
	if r := c.ClipFiles(1, 2, 3); r != input.ClipGone {
		t.Error(r)
	}
}

func TestNoticeSaysWhatAPasteMayBring(t *testing.T) {
	for r, want := range map[grant.Rights]string{
		grant.View | grant.Input | grant.ClipToPC:               "ProxyLink: technician Anna connected. They can see this screen, use the mouse and keyboard and put text on this PC's clipboard.",
		grant.View | grant.Input | grant.ClipToPC | grant.Files: "ProxyLink: technician Anna connected. They can see this screen, use the mouse and keyboard, put text, pictures and files on this PC's clipboard and copy files to and from this PC as the signed-in user.",
	} {
		if got := NoticeText("Anna", r, "en"); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", r, got, want)
		}
	}
	// the short form, for several people: pictures go only TO this PC
	all := grant.View | grant.Input | grant.Files | grant.ClipToPC | grant.ClipFromPC
	if got := canEN(all); got != "see this screen, use the mouse and keyboard, copy text and files to and from this PC, and put pictures on its clipboard" {
		t.Error(got)
	}
	for many, want := range map[bool]string{false: "και να βάζει εικόνες στο πρόχειρό του", true: "και να βάζουν εικόνες στο πρόχειρό του"} {
		if got := canEL(all, many); !strings.HasSuffix(got, want) {
			t.Error(got)
		}
	}
	if got := canEN(grant.View | grant.Input | grant.Files | grant.ClipFromPC); got != "see this screen, use the mouse and keyboard, and copy text and files to and from this PC" {
		t.Error(got)
	}
}
