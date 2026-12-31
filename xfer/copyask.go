// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import "time"

// What the files worker asks the input loop about a copy made on this PC (streamer/copied.go).
const (
	CopyRead   byte = iota + 1 // may the clipboard be read for this copy key?
	CopyAnswer                 // it was read: may the answer leave?
	CopyFetch                  // may the first byte of what was sealed as copy Copy leave?
)

type CopyAsk struct {
	Step  byte
	Key   uint64 // the number of the C or X key; 0: the button
	Locks uint64 // CopyAnswer: as the answer to CopyRead said
	Clip  uint32 // CopyAnswer: the clipboard's number, read while it was open
	Copy  uint32 // CopyAnswer: the copy whose bytes are to be fetched, 0: none; CopyFetch: which
}

// CopyMay: R other than ok: refused with this word (the lock, the hold, the end). None: nothing, not proven, or not for
// this person: one answer for all of them.
type CopyMay struct {
	R      Result
	None   bool
	Guest  bool
	Any    bool          // the button: whatever is there
	Clip   uint32        // the number that is proven
	NewFor time.Duration // so long another number is still taken for this person's copy
	Locks  uint64
}
