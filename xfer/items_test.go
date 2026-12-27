// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/hex"
)

// What several tests of Rename and Delete share.
const (
	fxSession = "0f8fad5bd9cb469fa16570867728950e"
	fxWritten = 133795584000000000 // a raw Windows time
	fxID      = 0x0012000000034567 // an NTFS file id: sequence number, record number
)

func sid(hexs string) (out [16]byte) {
	b, err := hex.DecodeString(hexs)
	if err != nil || len(b) != 16 {
		panic("fixture session id")
	}
	copy(out[:], b)
	return out
}

func aFile(dir byte) Transfer {
	t := Transfer{Device: "t482", Link: 620, Session: sid(fxSession), ID: 40, Dir: dir, Folder: KnownDocuments, Name: "draft.docx",
		Kind: KindFile, ItemSize: 48213, ItemWritten: fxWritten, ItemID: fxID}
	if dir == Rename {
		t.NewName = "final.docx"
	}
	return t
}

func aFolder(dir byte) Transfer {
	t := aFile(dir)
	t.Name, t.Kind, t.ItemSize, t.ItemWritten = "Invoices", KindFolder, 0, 0
	if dir == Rename {
		t.NewName = "Invoices 2026"
	}
	return t
}

func with(t Transfer, f func(*Transfer)) Transfer { f(&t); return t }
