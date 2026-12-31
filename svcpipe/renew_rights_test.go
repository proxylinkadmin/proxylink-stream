// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"io"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The stricter rule: a renew whose rights differ from
// the registered session's, FEWER or MORE, ends the service's record at once:
// the helper and the notice go, Ctrl+Alt+Del and the clipboard are refused
// until a new start grant is registered. Before: the service narrowed (and a
// renew with more rights kept the old ones), so the record lived on.
func TestARenewWithOtherRightsEndsTheServiceRecord(t *testing.T) {
	all := grant.View | grant.Input | grant.ClipToPC | grant.ClipFromPC
	for _, tc := range []struct {
		name         string
		start, renew grant.Rights
	}{
		{"fewer", all, grant.View | grant.Input},
		{"more", grant.View | grant.Input | grant.ClipFromPC, all},
		{"view only", all, grant.View},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			f.plat.helper = func(r io.Reader, w io.Writer) {
				_ = ServeHelper(r, w, func([]uint16) error { return nil }, func() ([]uint16, uint32, error) { return []uint16{'x'}, 7, nil })
			}
			s := f.startFor(t, tc.start, f.now.Add(time.Minute))
			if r, _ := f.srv.Handle(TClipGet, nil); r != input.Applied {
				t.Fatalf("clipboard before the renew: %s", r)
			}
			f.plat.mu.Lock()
			endedBefore := f.plat.ended
			f.plat.mu.Unlock()
			if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, s, tc.renew, f.now.Add(10*time.Minute), grant.Renew)); r != input.RightsChanged {
				t.Fatalf("a renew with other rights answered %s, want %s", r, input.RightsChanged)
			}
			if f.srv.Counts.RightsChanged != 1 || f.srv.Counts.Renewed != 0 {
				t.Fatalf("counts %+v", f.srv.Counts)
			}
			f.plat.mu.Lock()
			ended := f.plat.ended - endedBefore
			f.plat.mu.Unlock()
			if ended != 1 {
				t.Fatalf("the notice was ended %d times, want 1", ended)
			}
			for _, op := range []byte{TSAS, TClipGet} {
				if r, _ := f.srv.Handle(op, nil); r != input.NoRight {
					t.Fatalf("%q after the rights changed: %s", op, r)
				}
			}
			if r, _ := f.srv.Handle(TClipPut, unitsBytes([]uint16{'a'})); r != input.NoRight {
				t.Fatalf("put after the rights changed: %s", r)
			}
			// a later renew of that session, even with the old rights, opens nothing
			if r, _ := f.srv.Handle(TRenew, f.renewMsg(t, s, tc.start, f.now.Add(10*time.Minute), grant.Renew)); r != input.NoRight {
				t.Fatalf("a renew after the end: %s", r)
			}
			f.srv.mu.Lock()
			h := f.srv.help
			f.srv.mu.Unlock()
			if h != nil {
				t.Fatal("the helper outlived the session")
			}
		})
	}
}
