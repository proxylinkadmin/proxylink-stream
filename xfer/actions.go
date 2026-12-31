// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"math"
	"strconv"
	"strings"
)

// Files parity, the contract: what a signed Rename or Delete may say, where a person may ask
// for one, and what its answer means. Pure functions only: what renames and
// deletes is act.go.

const (
	KindFile   byte = 1
	KindFolder byte = 2

	// FlagPermanent (Delete only): not to the Recycle Bin. A separate signed
	// yes of the person.
	FlagPermanent byte = 1 << 0
	// FlagNoMarkAccepted is RESERVED for an upload to a drive that cannot mark
	// a file as coming from the internet. Version 3 carries no upload,
	// so version 3 refuses it always; an upload with flags is version 4.
	FlagNoMarkAccepted byte = 1 << 1
	// FlagWhole (Delete of a folder to the bin only): with everything in it. A signed yes of
	// the person, who was told how many items are in it (whole.go). Never with FlagPermanent.
	FlagWhole byte = 1 << 2

	// KnownDrives: the folder word that lists the local drives. A LIST word
	// only: CheckFolder and IsKnownFolder refuse it, so it is no place for a
	// transfer, a clean list or an audit word. CheckListFolder takes it.
	KnownDrives = "known:drives"

	// CapFilesActions: what ingest says it can (`can` of the authorize call)
	// when it knows version 3, directions 4 and 5 and words 40 to 46.
	CapFilesActions = "files-actions"
)

// The rules a version 3 transfer can break, beside the Ref* words of names.go.
const (
	RefFlags       = "action_flags"
	RefKind        = "action_kind"
	RefItem        = "action_item"
	RefNewName     = "action_new_name"
	RefMoves       = "action_moves_no_bytes"
	RefSameNewName = "new_name_is_the_old_name"
)

// fileIDInvalid is Windows' "no id" (FILE_INVALID_FILE_ID).
const fileIDInvalid = math.MaxUint64

// ActionRule: "" when a Rename or a Delete says only what it may, else the
// first rule it breaks. The signer refuses to sign on the same words.
func (t Transfer) ActionRule() string {
	switch {
	case t.Size != 0 || t.Cap != 0 || t.Offset != 0 || t.ResumeOf != 0 || t.Replace || t.Base != 0:
		return RefMoves
	case t.Flags != 0 && t.Dir != Delete,
		t.Flags != 0 && t.Flags != FlagPermanent && (t.Flags != FlagWhole || t.Kind != KindFolder):
		return RefFlags
	}
	switch t.Kind {
	case KindFile:
		// Windows' own numbers are signed 64-bit. With neither an id nor a time
		// two files of one size cannot be told apart.
		if t.ItemSize > math.MaxInt64 || t.ItemWritten > math.MaxInt64 || t.ItemID == fileIDInvalid ||
			t.ItemID == 0 && t.ItemWritten == 0 {
			return RefItem
		}
	case KindFolder:
		// a folder is compared by its id alone: it must have one, and
		// what the PC will not compare is not signed
		if t.ItemSize != 0 || t.ItemWritten != 0 || t.ItemID == 0 || t.ItemID == fileIDInvalid {
			return RefItem
		}
	default:
		return RefKind
	}
	if t.Dir == Rename {
		return CheckRename(t.Folder, t.Name, t.NewName, t.Kind)
	}
	if t.NewName != "" {
		return RefNewName
	}
	return CheckItem(t.Folder, t.Name, t.Kind)
}

// rawFileID: the two halves of BY_HANDLE_FILE_INFORMATION's file index as one
// number. The volume's serial number is NOT in it.
func rawFileID(high, low uint32) uint64 { return uint64(high)<<32 | uint64(low) }

// ItemFileID: the file id a list carries and a version 3 transfer signs: the raw 64-bit id on NTFS, 0 on every other file
// system. fs is the volume's own name for it (Dir.FileSystem): FAT and exFAT
// give a number too, and ReFS a cut one, so the value cannot tell.
func ItemFileID(fs string, high, low uint32) uint64 {
	id := rawFileID(high, low)
	if fs != "NTFS" || id == fileIDInvalid {
		return 0
	}
	return id
}

// CheckItem: may this item be renamed or deleted, by the words: it is where an
// upload may go, its name passes CheckName, and a folder is not itself
// a protected one (Documents\WindowsPowerShell). A file of a refused
// upload kind may be deleted or renamed away. The PC judges the RESOLVED paths
// again.
func CheckItem(folder, name string, kind byte) string {
	if r := CheckUploadFolder(folder); r != "" {
		return r
	}
	if r := CheckName(name); r != "" {
		return r
	}
	switch kind {
	case KindFile:
		return ""
	case KindFolder:
		return CheckUploadFolder(below(folder, name))
	}
	return RefKind
}

// CheckRename: CheckItem on the old name, then the new name by the
// rules of an upload (a file) or of a make-folder, the joined path included (a
// folder). Only-capitals is a change; the same bytes are none.
func CheckRename(folder, name, newName string, kind byte) string {
	if r := CheckItem(folder, name, kind); r != "" {
		return r
	}
	if newName == name {
		return RefSameNewName
	}
	if kind == KindFile {
		return CheckUploadName(newName)
	}
	if r := CheckFolderName(newName); r != "" {
		return r
	}
	return CheckUploadFolder(below(folder, newName))
}

// KnownFrom: the folder word that lists the REST of a large folder: "known:from\2000\C:\big" is
// C:\big without its first 2000 entries. One answer holds MaxEntries at most, so its size, and what
// ingest lets through, stay what they were; the page asks again for as long as the answer says
// "more". A LIST word only, like KnownDrives: CheckFolder refuses it. The page signs it with the
// rest of its request (ListTag).
const KnownFrom = "known:from"

// listFromMost: the last place a list may begin at. A folder is read from its start each time.
const listFromMost = 1000000

// listFrom: the folder a list is about, and how many entries to leave out.
func listFrom(f string) (folder string, from int) {
	if !supportRules {
		return f, 0 // a managed PC's program does not know the word: fields, as before it
	}
	rest, ok := strings.CutPrefix(f, KnownFrom+`\`)
	if !ok {
		return f, 0
	}
	n, folder, ok := strings.Cut(rest, `\`)
	from, err := strconv.Atoi(n)
	if !ok || err != nil || from < 1 || from > listFromMost || strconv.Itoa(from) != n {
		return f, 0 // no folder's name: CheckFolder refuses it
	}
	return folder, from
}

// CheckListFolder: what the LIST verb may name: a folder, the rest of one, or KnownDrives.
func CheckListFolder(f string) string {
	if f == KnownDrives {
		return ""
	}
	folder, _ := listFrom(f)
	return CheckFolder(folder)
}

// pcActsOn: the directions the worker and the service of THIS tree carry out.
// A direction is added here together with what does it: both gates once treated
// what is neither Up nor MakeFolder as a download, and a signed delete of an
// empty file would have answered ok.
func pcActsOn(dir byte) bool { return dir == Up || dir == Down || dir == MakeFolder || isAct(dir) }

// isAct: the two the one-shot process does (act.go).
func isAct(dir byte) bool { return dir == Rename || dir == Delete }

// ---- what an action's answer means ----------------------------------

// Who said the end's word: ingest tells the ProxyLink server with every end. The number on
// the PC's connection says nothing of it, and ingest makes ends of its own
// (session_ended, revoked, bad_frame) with the PC's words.
const (
	ByPC     = "pc"
	ByIngest = "ingest"

	// NotRelayed is ingest's own word: the ProxyLink server signed it and ingest did NOT
	// hand it to the PC. Never a Result: a PC cannot say it.
	NotRelayed = "not_relayed"
)

// The final states of a MakeFolder, a Rename or a Delete.
const (
	OutcomeDone    = "done"
	OutcomeFailed  = "failed" // proven: nothing happened
	OutcomeUnknown = "outcome_unknown"
)

// provesNothing: the words that prove the PC did nothing, for all three
// actions. An ALLOW list: a word added later is outcome_unknown until somebody
// puts it here. Not here: Replayed (the earlier delivery of this id may have
// acted, or be acting now) and FolderPartlyDeleted (something IS gone).
var provesNothing = map[Result]bool{
	Exists: true, NotAsListed: true, InUse: true, FolderNotEmpty: true, NoRecycleBin: true,
	NotFound: true, Denied: true, Locked: true, WaitingForClick: true, NoUser: true,
	Fields: true, BadAuth: true, NotThis: true, NoRight: true, Expired: true,
	// the place, name, path and link words
	UploadPlace: true, StartupFolder: true, NetworkPath: true,
	ExplorerFile: true, ExistsUnderAnotherName: true,
	PathTooLong: true, NotAFolder: true, FolderIsALink: true,
}

// provesNothingFor: the list of ONE action. NoMotW is proof for a make-folder
// only: the helper says it before it makes anything. TooBigForBin is proof for a
// delete to the bin only: the size is compared before Windows is asked, and no
// other action has a limit.
func provesNothingFor(dir byte, permanent bool, r Result) bool {
	return provesNothing[r] || r == NoMotW && dir == MakeFolder || r == TooBigForBin && dir == Delete && !permanent
}

// gateWord: what the worker and the service find out about the session, the
// signature or the desktop. Never about the item, so never proof once the
// action was handed to the process that acts (ActionWordWhen).
var gateWord = map[Result]bool{BadAuth: true, NotThis: true, NoRight: true, Expired: true, Locked: true, WaitingForClick: true, NoUser: true}

func resultOf(word string) (Result, bool) {
	for r := Result(0); r < resultCount; r++ {
		if r.String() == word {
			return r, true
		}
	}
	return 0, false
}

// ActionOutcome: the final state of a signed single MakeFolder, Rename or
// Delete from the end's word and who said it. Everything not proven is
// outcome_unknown: a by that is missing or unknown, an unknown word, no end at
// all ("", ""), and any other direction. A folder inside a folder copy is
// MemberOutcome's.
func ActionOutcome(dir byte, permanent bool, by, word string) string {
	if dir != MakeFolder && dir != Rename && dir != Delete {
		return OutcomeUnknown
	}
	if by == ByIngest && word == NotRelayed {
		return OutcomeFailed
	}
	r, known := resultOf(word)
	switch {
	case by != ByPC || !known:
		return OutcomeUnknown
	case r == OK, r == DeletedNotInBin && dir == Delete && !permanent:
		return OutcomeDone // 44: it is gone, for good; the record says so
	case provesNothingFor(dir, permanent, r):
		return OutcomeFailed
	}
	return OutcomeUnknown
}

// MemberAsksAgain: the copy pauses and asks for the same folder again, with a
// new transfer. Nothing is said of the folder yet.
const MemberAsksAgain = "asks_again"

// MemberOutcome: a MakeFolder that is a member of a folder copy. Until ingest
// says CapFilesActions there is no by, and the word alone is read: ok and
// exists are made, the pauses are asked again, a word of the list is failed and
// every other one not known (Failed is said only of what is proven;
// the copy itself goes on by BatchEffect, as ever). From then on
// ActionOutcome's table holds, but exists is still made and a pause still asked
// again (asking twice is safe: a folder made after all answers exists).
func MemberOutcome(filesActions bool, by, word string) string {
	r, known := resultOf(word)
	if !filesActions || by == ByPC {
		switch {
		case known && (r == OK || r == Exists):
			return OutcomeDone
		case known && BatchEffect(r, false) == BatchPauses:
			return MemberAsksAgain
		}
	}
	if !filesActions {
		by = ByPC // nobody says who spoke: the word is taken as the PC's, as today
	}
	return ActionOutcome(MakeFolder, false, by, word)
}

// When the PC may say a word to an action.
const (
	SaysBefore = "before" // only before the action is handed to the process that acts
	SaysAfter  = "after"  // only from that process
	SaysBoth   = "both"
	SaysNever  = "never"
)

// ActionWordWhen: the PC's rule behind ActionOutcome. The list proves that
// nothing happened only if the worker and the service stop saying its words of
// their own once the action was handed over: a grant that runs out DURING a
// delete is not expired, it is the acting process's answer, or helper_failed.
func ActionWordWhen(dir byte, permanent bool, word string) string {
	r, known := resultOf(word)
	if !known || dir != MakeFolder && dir != Rename && dir != Delete {
		return SaysNever
	}
	switch {
	case r == OK, (r == DeletedNotInBin || r == FolderPartlyDeleted) && dir == Delete && !permanent, r == FolderLeft && dir == MakeFolder:
		return SaysAfter
	case gateWord[r], r == Replayed:
		return SaysBefore
	case r == Busy, r == SessionEnded:
		// today's make-folder says both afterwards too (no answer in time, the
		// session changed); neither proves anything
		if dir == MakeFolder {
			return SaysBoth
		}
		return SaysBefore
	case r == HelperFailed, provesNothingFor(dir, permanent, r):
		return SaysBoth
	}
	return SaysNever
}

// NotRelayedEnd: what ingest tells the ProxyLink server of a transfer it does not hand to
// the PC: NotRelayed, or "" for nothing at all. seen: this id came before in
// this session (relayed or refused: its first end stands). writeStarted: a
// write of this id to ANY connection of the PC was begun, so the PC may have
// it. An id that was ended with NotRelayed counts as seen: it is never written
// later.
func NotRelayedEnd(seen, writeStarted bool) string {
	if seen || writeStarted {
		return ""
	}
	return NotRelayed
}

// OpenTransfer: one transfer ingest wrote to this connection of the PC and has
// no end for. Answered: the PC has named it already (an ack, a byte, a pause).
type OpenTransfer struct {
	ID       uint64 `json:"id"`
	Dir      byte   `json:"dir"`
	Answered bool   `json:"answered"`
}

// EndOf: which of the open transfers (oldest first) an end frame that names id
// is for; 0: none. The PC answers what it cannot verify with id 0. That is
// taken for the oldest unanswered COPY, as ever, and never for an action: a
// MakeFolder, a Rename or a Delete ends only by an answer that names it. abort:
// the copy was ended by such a guess, so ingest also sends the PC an abort for
// it: the answer may have been an action's, and the PC would go on with the
// copy and keep its slot.
func EndOf(open []OpenTransfer, id uint64) (ends uint64, abort bool) {
	for _, o := range open {
		if id != 0 && o.ID == id || id == 0 && !o.Answered && (o.Dir == Up || o.Dir == Down) {
			return o.ID, id == 0
		}
	}
	return 0, false
}
