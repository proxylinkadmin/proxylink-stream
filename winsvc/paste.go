// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// wirePaste: the service pipe asks the files gate for a paste, and tells it when a person's session is over.
func wirePaste(srv *svcpipe.Server, files *xfer.Service) {
	srv.OnClipFiles = func(session [grant.SessionLen]byte, what byte, paste, count uint32) input.Result {
		return pasteResult(files.SetClipboard(session, what, paste, count))
	}
	srv.OnPersonEnd = files.EndPastes
}

// pasteResult: the files gate's word about a paste, as the answer to the key message that asked for it. Only what the
// page acts on differently keeps a word of its own.
func pasteResult(r xfer.Result) input.Result {
	switch r {
	case xfer.OK:
		return input.Applied
	case xfer.NotFound:
		return input.ClipGone // send it again
	case xfer.NoUser:
		return input.NoUser
	case xfer.Locked:
		return input.SecureDesktop
	case xfer.NoRight:
		return input.NoRight
	case xfer.TooBig:
		return input.ClipTooLong
	}
	return input.ClipFailed
}
