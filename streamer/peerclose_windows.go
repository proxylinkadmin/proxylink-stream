// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package streamer

import "syscall"

// Winsock's own number for a reset by the peer (10054). syscall.ECONNRESET on Windows is an
// invented constant that no socket call returns. WSAECONNABORTED (10053) is NOT here: Windows
// also gives it for a connection its own stack gave up on (a network drop).
var peerErrnos = []syscall.Errno{syscall.WSAECONNRESET}
