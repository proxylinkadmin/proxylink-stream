// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
)

// Every transfer is authorised by the authorise step (the ProxyLink server in the product,
// the Authority stand-in here) with the SAME Ed25519 key as the grants, over
// exactly the fields the PC acts on. The PC (the
// service, and the worker before it) refuses a transfer whose signature does
// not verify, that names another device, link or session, whose id was used
// before in this session, or whose fields break a rule. So no file is written
// or read on a PC without a row on the server first.
//
// The encoding is fixed and strict: the label, then fixed-width numbers, then
// folder and name as the EXACT UTF-8 bytes the server stored, each with a 2-byte
// length (no normalisation, no case folding on either side), then the
// signature. Nothing may follow it.
//
// A transfer is valid only while the session's grant is (it has no clock of
// its own): the service checks the registered grant's expiry on every frame.
//
// The COMMIT is a second signature, over (session, transfer,
// size, sha256 of the whole file), made when the PAGE posted the hash it
// computed as it read the file to the app host. The PC renames the part file
// to its name only when that signature verifies, the bytes the service passed
// to the helper hash to it, and the helper's hash of what is on disk equals
// it. A compromised edge or ingest that changes the bytes cannot make it.

const (
	Up   byte = 1 // the technician's file to the PC
	Down byte = 2 // the PC's file to the technician
	// MakeFolder: make ONE folder level,
	// Name, in Folder, as the console user. No data frame either way: the PC
	// answers with one end. Size, Cap, Offset and ResumeOf are 0, Replace is
	// false. An older PC refuses it in Check as fields, before any disk.
	MakeFolder byte = 3
	// Rename and Delete: signed as
	// version 3 and as nothing else. No data frame, no commit, one end
	// (act.go).
	Rename byte = 4
	Delete byte = 5

	// MaxCap is this build's ceiling for one file (1 GiB up to
	// 0.1.3). The server's own number is the same, and it signs more than
	// 1 GiB only for a release on its list. A signature naming more is refused
	// whatever it says.
	MaxCap = 50 << 30

	labelTransfer = "proxylink-stream-transfer-v1\x00"
	labelCommit   = "proxylink-stream-commit-v1\x00"
	labelClean    = "proxylink-stream-clean-v1\x00"
	version       = 1
	// versionBase: a transfer that names a batch base (Base >
	// 0). The base is signed, so the gate (the service) takes it from the
	// signature, never from ingest. A transfer with no base keeps version 1
	// byte for byte; an older PC refuses version 2 as a shape it does not know.
	versionBase = 2
	// versionAction: a Rename or a Delete, never another direction.
	// Versions 1 and 2 stay byte for byte, and never carry one of the two.
	versionAction = 3
	MaxClean      = 32
)

var (
	ErrAuth     = errors.New("xfer: signature does not verify")
	ErrShape    = errors.New("xfer: not a well-formed authorisation")
	ErrNotThis  = errors.New("xfer: not for this device, link and session")
	ErrFields   = errors.New("xfer: a signed field breaks a rule")
	ErrReplayed = errors.New("xfer: this transfer id was used before in this session")
)

// Transfer is what the authorise step signs for one transfer.
type Transfer struct {
	Device   string
	Link     uint64
	Session  [16]byte
	ID       uint64
	Dir      byte
	Folder   string // exact bytes the server stored
	Name     string
	Size     uint64 // declared
	Cap      uint64
	Offset   uint64 // > 0 only for a resume
	ResumeOf uint64 // the transfer this one continues (0: none)
	Replace  bool   // the technician confirmed "Replace" for this name
	// Base: the byte length of Folder's prefix that is
	// the batch's target folder ("known:downloads" of
	// "known:downloads\Invoices\2024"), 0 = no batch (version 1). The base
	// itself is resolved as an upload's folder always was; every component
	// BELOW it is opened without following a link and must be the folder of
	// exactly that name, so a folder swapped for a junction between
	// two requests of a batch gives a refusal, never a redirect.
	Base uint16

	// Version 3 only (Rename, Delete): the item as the person saw
	// it in the list. All zero in every other direction.
	Flags       byte   // FlagPermanent or FlagWhole; any other bit is refused
	Kind        byte   // KindFile or KindFolder
	ItemSize    uint64 // a file's size as listed; 0 for a folder
	ItemWritten uint64 // a file's last write, raw Windows time (100 ns since 1601); 0 for a folder
	ItemID      uint64 // ItemFileID: the raw NTFS id, without the volume; 0 on any other file system (files only)
	NewName     string // Rename only

	// ver: the wire's version when it is NOT the one the fields ask for (0:
	// it is). Check refuses such a transfer; it is kept, not refused in
	// ParseTransfer, so the refusal still names the transfer's id.
	ver byte
}

// versionFor: the one version that may carry this transfer.
func (t Transfer) versionFor() byte {
	switch {
	case t.Dir == Rename || t.Dir == Delete:
		return versionAction
	case t.Base > 0:
		return versionBase
	}
	return version
}

func (t Transfer) body() []byte {
	v := t.versionFor()
	if t.ver != 0 {
		v = t.ver
	}
	b := append([]byte(labelTransfer), v, byte(len(t.Device)))
	b = append(b, t.Device...)
	b = binary.BigEndian.AppendUint64(b, t.Link)
	b = append(b, t.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, t.ID)
	b = append(b, t.Dir)
	b = binary.BigEndian.AppendUint64(b, t.Size)
	b = binary.BigEndian.AppendUint64(b, t.Cap)
	b = binary.BigEndian.AppendUint64(b, t.Offset)
	b = binary.BigEndian.AppendUint64(b, t.ResumeOf)
	b = append(b, b2b(t.Replace))
	if v == versionBase {
		b = binary.BigEndian.AppendUint16(b, t.Base)
	}
	if v == versionAction {
		b = append(b, t.Flags, t.Kind)
		b = binary.BigEndian.AppendUint64(b, t.ItemSize)
		b = binary.BigEndian.AppendUint64(b, t.ItemWritten)
		b = binary.BigEndian.AppendUint64(b, t.ItemID)
		b = appendStr(b, t.NewName)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(t.Folder)))
	b = append(b, t.Folder...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(t.Name)))
	return append(b, t.Name...)
}

func b2b(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// Sign: the authorise step's side.
func (t Transfer) Sign(priv ed25519.PrivateKey) []byte {
	b := t.body()
	return append(b[len(labelTransfer):], ed25519.Sign(priv, b)...)
}

// ParseTransfer reads a signed transfer and verifies its signature. It does
// NOT check device, session or rules: Verify does.
func ParseTransfer(pub ed25519.PublicKey, wire []byte) (Transfer, error) {
	var t Transfer
	r := reader{b: wire}
	v := r.u8()
	if v != version && v != versionBase && v != versionAction {
		return t, ErrShape
	}
	t.Device = string(r.bytes(int(r.u8())))
	t.Link = r.u64()
	copy(t.Session[:], r.bytes(16))
	t.ID = r.u64()
	t.Dir = r.u8()
	t.Size, t.Cap, t.Offset, t.ResumeOf = r.u64(), r.u64(), r.u64(), r.u64()
	rep := r.u8()
	if v == versionBase {
		if t.Base = r.u16(); t.Base == 0 {
			return Transfer{}, ErrShape // one encoding per meaning: no base is version 1
		}
	}
	if v == versionAction {
		t.Flags, t.Kind = r.u8(), r.u8()
		t.ItemSize, t.ItemWritten, t.ItemID = r.u64(), r.u64(), r.u64()
		t.NewName = string(r.bytes(int(r.u16())))
	}
	if v != t.versionFor() {
		t.ver = v
	}
	t.Folder = string(r.bytes(int(r.u16())))
	t.Name = string(r.bytes(int(r.u16())))
	sig := r.bytes(ed25519.SignatureSize)
	if r.bad || len(r.b) != 0 || rep > 1 {
		return Transfer{}, ErrShape
	}
	t.Replace = rep == 1
	if !ed25519.Verify(pub, append([]byte(labelTransfer), wire[:len(wire)-ed25519.SignatureSize]...), sig) {
		return Transfer{}, ErrAuth
	}
	return t, nil
}

// Check: the rules every PC side applies to a verified transfer, for the
// session it holds.
func (t Transfer) Check(device string, link uint64, session [16]byte) error {
	if t.Device != device || t.Link != link || t.Session != session {
		return ErrNotThis
	}
	if t.ID == 0 || t.ver != 0 {
		return ErrFields // ver: a direction in a version that may not carry it
	}
	switch t.Dir {
	case Up, Down, MakeFolder:
		if t.Flags != 0 || t.Kind != 0 || t.ItemSize != 0 || t.ItemWritten != 0 || t.ItemID != 0 || t.NewName != "" {
			return ErrFields // versions 1 and 2 have no such field
		}
	case Rename, Delete:
		if t.ActionRule() != "" {
			return ErrFields
		}
		return nil
	default:
		return ErrFields
	}
	if t.Base > 0 && (t.Dir == Down || int(t.Base) > len(t.Folder) || !baseOf(t.Folder[:t.Base], t.Folder)) {
		return ErrFields // a base only for a batch's uploads and folders, a whole-component prefix
	}
	if t.Dir == MakeFolder {
		if t.Size != 0 || t.Cap != 0 || t.Offset != 0 || t.ResumeOf != 0 || t.Replace {
			return ErrFields
		}
		if CheckUploadFolder(t.Folder) != "" || CheckFolderName(t.Name) != "" || CheckUploadFolder(below(t.Folder, t.Name)) != "" {
			return ErrFields // the folder name rule; the joined path keeps the upload rules (PowerShell, length)
		}
		return nil
	}
	if t.Cap > MaxCap || t.Size > t.Cap || t.Offset > t.Size {
		return ErrFields
	}
	if (t.Offset > 0) != (t.ResumeOf != 0) || t.ResumeOf == t.ID {
		return ErrFields // a resume names both what it continues and where
	}
	if t.Dir == Down && (t.Offset != 0 || t.Replace) {
		return ErrFields // only uploads resume; a download never replaces
	}
	if _, _, clip := ClipFolder(t.Folder); clip && t.Dir == Up {
		if t.Base != 0 || t.Offset != 0 || t.Replace || CheckClipUpload(t.Folder, t.Name, t.Size) != "" {
			return ErrFields // a paste is new: nothing to go on with, nothing to replace, no folder copy (clipword.go)
		}
		return nil
	}
	if isCopied(t) { // what was copied on this PC (copied.go)
		if CheckCopiedDownload(t.Folder, t.Name, t.Size) != "" {
			return ErrFields
		}
		return nil
	}
	if CheckFolder(t.Folder) != "" || CheckName(t.Name) != "" {
		return ErrFields
	}
	if t.Dir == Up && (CheckUploadFolder(t.Folder) != "" || CheckUploadName(t.Name) != "") {
		return ErrFields // the upload places and the Explorer-file switch: the PC's gates refuse them too
	}
	return nil
}

// baseOf: base is folder or a whole-component prefix of it, and an upload
// place by the words (the helper judges the RESOLVED base again).
func baseOf(base, folder string) bool {
	if base == "" || CheckUploadFolder(base) != "" || !strings.HasPrefix(folder, base) {
		return false
	}
	return len(folder) == len(base) || folder[len(base)] == '\\' || strings.HasSuffix(base, `\`) // a drive's root
}

// Commit is the second signature.
type Commit struct {
	Session [16]byte
	ID      uint64
	Size    uint64
	SHA256  [32]byte
}

func (c Commit) body() []byte {
	b := append([]byte(labelCommit), c.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, c.ID)
	b = binary.BigEndian.AppendUint64(b, c.Size)
	return append(b, c.SHA256[:]...)
}

// CommitLen: the wire length of a signed commit.
const CommitLen = 16 + 8 + 8 + 32 + ed25519.SignatureSize

func (c Commit) Sign(priv ed25519.PrivateKey) []byte {
	b := c.body()
	return append(b[len(labelCommit):], ed25519.Sign(priv, b)...)
}

func ParseCommit(pub ed25519.PublicKey, wire []byte) (Commit, error) {
	var c Commit
	if len(wire) != CommitLen {
		return c, ErrShape
	}
	copy(c.Session[:], wire)
	c.ID = binary.BigEndian.Uint64(wire[16:])
	c.Size = binary.BigEndian.Uint64(wire[24:])
	copy(c.SHA256[:], wire[32:64])
	if !ed25519.Verify(pub, append([]byte(labelCommit), wire[:64]...), wire[64:]) {
		return Commit{}, ErrAuth
	}
	return c, nil
}

// Clean lists part files the authorise step knows were left on this device
// for this user more than 24 hours ago: the helper deletes
// exactly these, by handle, only a regular file that is no reparse point and
// carries our suffix. SYSTEM never deletes one.
type Clean struct {
	Device  string
	Session [16]byte
	Parts   []Part
}

// Part names one part file: the folder and the name it was being written
// as (the part is Name + PartSuffix in Folder).
type Part struct{ Folder, Name string }

func (c Clean) body() []byte {
	b := append([]byte(labelClean), byte(len(c.Device)))
	b = append(b, c.Device...)
	b = append(b, c.Session[:]...)
	b = append(b, byte(len(c.Parts)))
	for _, p := range c.Parts {
		b = binary.BigEndian.AppendUint16(b, uint16(len(p.Folder)))
		b = append(b, p.Folder...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(p.Name)))
		b = append(b, p.Name...)
	}
	return b
}

func (c Clean) Sign(priv ed25519.PrivateKey) []byte {
	b := c.body()
	return append(b[len(labelClean):], ed25519.Sign(priv, b)...)
}

func ParseClean(pub ed25519.PublicKey, wire []byte) (Clean, error) {
	var c Clean
	r := reader{b: wire}
	c.Device = string(r.bytes(int(r.u8())))
	copy(c.Session[:], r.bytes(16))
	n := int(r.u8())
	if n > MaxClean {
		return Clean{}, ErrShape
	}
	for i := 0; i < n && !r.bad; i++ {
		f := string(r.bytes(int(r.u16())))
		nm := string(r.bytes(int(r.u16())))
		c.Parts = append(c.Parts, Part{f, nm})
	}
	sig := r.bytes(ed25519.SignatureSize)
	if r.bad || len(r.b) != 0 {
		return Clean{}, ErrShape
	}
	if !ed25519.Verify(pub, append([]byte(labelClean), wire[:len(wire)-ed25519.SignatureSize]...), sig) {
		return Clean{}, ErrAuth
	}
	for _, p := range c.Parts {
		if CheckUploadFolder(p.Folder) != "" || CheckName(p.Name) != "" { // parts are uploads'
			return Clean{}, ErrFields
		}
	}
	return c, nil
}

// reader: a strict cursor; any short read marks it bad and returns zeros.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) bytes(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return make([]byte, max(n, 0))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() byte    { return r.bytes(1)[0] }
func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.bytes(2)) }
func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.bytes(4)) }
func (r *reader) u64() uint64 { return binary.BigEndian.Uint64(r.bytes(8)) }
