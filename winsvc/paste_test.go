// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

func TestPasteResult(t *testing.T) {
	for r, want := range map[xfer.Result]input.Result{xfer.OK: input.Applied, xfer.NotFound: input.ClipGone, xfer.NoUser: input.NoUser, xfer.NoRight: input.NoRight, xfer.Locked: input.SecureDesktop,
		xfer.TooBig: input.ClipTooLong, xfer.Fields: input.ClipFailed, xfer.InUse: input.ClipFailed, xfer.HelperFailed: input.ClipFailed, xfer.Busy: input.ClipFailed} {
		if got := pasteResult(r); got != want {
			t.Errorf("%s: %s, want %s", r, got, want)
		}
	}
	// the one below answers before the one above stops waiting; and the kinds have the same numbers in both packages
	if xfer.PasteWait >= svcpipe.ClipFilesWait || svcpipe.ClipFilesWait >= input.PasteFilesWork {
		t.Error("the waits are not in order")
	}
	if xfer.ClipFiles != input.PasteFiles || xfer.ClipPicture != input.PastePicture || xfer.ClipText != input.PasteText || xfer.MaxPaste != input.MaxPaste {
		t.Error("two packages number a paste differently")
	}
}
