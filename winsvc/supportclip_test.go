// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"os"
	"strings"
	"testing"
)

// The clipboard helper of a support session exists on Windows only; what holds it to its rules is read here as
// text. That it really ends, and with whose token it runs, only Windows can show.
func TestTheSupportClipboardHelperInSource(t *testing.T) {
	body := func(file, from string) string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, s, ok := strings.Cut(string(b), from)
		if !ok {
			t.Fatalf("%s: no %q", file, from)
		}
		s, _, _ = strings.Cut(s, "\n}\n")
		return s
	}
	inOrder := func(what, s string, parts ...string) {
		for _, p := range parts {
			_, after, ok := strings.Cut(s, p)
			if !ok {
				t.Errorf("%s: %q is not there, or not in its place", what, p)
				return
			}
			s = after
		}
	}
	inOrder("the person's token is looked at before the helper starts",
		body("platform_windows.go", "func (p *platform) StartHelper()"), "userToken(p.sid)", "p.person(tok)", `p.spawnHelper(tok, job, []string{"clipboard"}`)
	inOrder("a support session starts it as it starts files",
		body("supportclip_windows.go", "func (p *supportPlatform) StartHelper()"), "p.h.clip == nil", "p.h.clip.start(p.sid, (*platform).StartHelper, nil)")
	inOrder("it ends with its worker, before the next one can start",
		body("support_windows.go", "func (h *SupportHost) StartWorker("), "WaitForSingleObject(p.proc", "h.endClip()", "w.done <- code")
	inOrder("the service waits until it is gone, and ends it first",
		body("support_windows.go", "func (h *SupportHost) Gone("), "h.clipGone(most)", "h.left.wait(most)", "<-clip")
	inOrder("a helper that started during the end is waited for",
		body("supportfiles_windows.go", "func (f *SupportFiles) start("), "if closed {", "stop()", "<-made.done:", "time.After(lateWait)", "return nil, nil, nil, xfer.ErrNoUser")
}
