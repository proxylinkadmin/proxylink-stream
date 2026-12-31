// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Result: one closed word per outcome, on every leg. The page shows the
// sentence for the word; nothing a PC process wrote is ever the reason text.
type Result byte

const (
	OK Result = iota
	NoRight
	Expired
	BadAuth
	NotThis
	Fields
	Replayed
	Busy
	NoUser
	Locked
	Exists
	PartExists
	StartupFolder
	NetworkPath
	NoMotW
	DiskFull
	Differs
	Removed
	NotFound
	Denied
	SizeChanged
	HelperFailed
	TooBig
	BadOrder
	NotActive
	Aborted
	LockedTooLong
	SessionEnded
	BadMAC
	BadFrame
	ListCapped
	Revoked
	ExistsUnderAnotherName
	UploadPlace
	ExplorerFile
	// folders. Appended at the END:
	// the list is numbered and an existing number never moves.
	NotAFolder    // a file is in the way of the folder to make
	FolderIsALink // a junction or a symbolic link (a name surrogate) is: never written through
	PathTooLong   // the resolved path would pass 247 (a folder) or 259 (a file) UTF-16 units
	FolderLeft    // a folder WE made landed where it may not and could not be removed (not empty): it stays
	// the hold after a secure desktop has its OWN
	// word (it was locked), so the page can say the one true thing: a click
	// the PC applies ends it. A write is not started; the batch pauses.
	// ONLY together with the deploy order of the folder words: an ingest
	// that does not know this number reads it as a malformed answer.
	WaitingForClick
	// Files parity. the ProxyLink server, the page and
	// ingest know them BEFORE a PC release that says one is on any list:
	// InUse also replaces Denied on today's uploads and downloads.
	NotAsListed     // 40: the item is not the one that was listed; nothing was done
	InUse           // 41: another program has the file open; nothing was done
	FolderNotEmpty  // 42: a permanent delete, or a first-step one, of a folder that is not empty; nothing was done
	NoRecycleBin    // 43: the bin is off or missing, or Windows asked and was stopped; nothing was done
	DeletedNotInBin // 44: a delete to the bin: the item is GONE and is not in the bin
	// what trials of the bin on Windows 11 added
	TooBigForBin        // 45: a delete to the bin: as large as the bin's limit or larger; Windows was not asked, nothing was done
	FolderPartlyDeleted // 46: RESERVED: a full folder was stopped on its way to the bin; some of what was in it is gone
	resultCount
)

var resultWords = [...]string{"ok", "no_right", "expired", "bad_auth", "not_this", "fields", "replayed", "busy",
	"no_user", "locked", "exists", "part_exists", "startup_folder", "network_path", "no_mark_of_the_web",
	"disk_full", "differs", "removed_by_security_software", "not_found", "denied", "size_changed", "helper_failed",
	"too_big", "bad_order", "not_active", "aborted", "locked_too_long", "session_ended", "bad_mac", "bad_frame",
	"list_capped", "revoked", "exists_under_another_name",
	"upload_place", "explorer_file",
	"not_a_folder", "folder_is_a_link", "path_too_long_for_windows", "folder_made_not_removed",
	"waiting_for_click",
	"not_as_listed", "in_use", "folder_not_empty", "no_recycle_bin", "deleted_not_in_bin",
	"too_big_for_bin", "folder_partly_deleted"}

func (r Result) String() string {
	if int(r) < len(resultWords) {
		return resultWords[r]
	}
	return fmt.Sprintf("result_%d", byte(r))
}

// Valid: a byte that names a result (a helper's or a PC's byte outside the
// list is a malformed answer).
func (r Result) Valid() bool { return r < resultCount }

// ---- frames on the pipes (worker <-> service <-> helper) -------------------
//
// type(1) | length(4, big endian) | payload, at most MaxPipe. The same shape
// as svcpipe's, with room for one data block of BlockMsg bytes.

const (
	BlockMsg = 32 * 1024 // file bytes per pipe request and per answer
	MaxPipe  = BlockMsg + 4096
	// ListBudget: the most bytes one listing answer may carry (the
	// SERVICE enforces it, the helper's own cap of MaxEntries is a courtesy).
	ListBudget = 512 * 1024
	MaxEntries = 2000
	// listHead: what stands before the helper's listing on its pipe: the serial number
	// of the volume (4), for the service, which takes it off (Service.list).
	listHead  = 4
	maxAnswer = 5 + listHead + ListBudget
)

var ErrPipe = errors.New("xfer: bad pipe frame")

func writePipe(w io.Writer, typ byte, p []byte) error {
	if len(p) > MaxPipe && typ != TAnswer || len(p) > maxAnswer {
		return ErrPipe
	}
	b := make([]byte, 5, 5+len(p))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], uint32(len(p)))
	_, err := w.Write(append(b, p...))
	return err
}

// readPipe refuses a frame announcing more than max BEFORE reading it.
func readPipe(r io.Reader, max int) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[1:]))
	if n < 0 || n > max {
		return 0, nil, fmt.Errorf("%w: %d bytes announced", ErrPipe, n)
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[0], p, err
}

// Pipe request types. worker -> service, each payload id(4) | ...:
//
//	'T' signed transfer                      -> result
//	'M' held(4, ms) signed transfer          -> result (a make-folder, with how long the worker held it)
//	'X' held(4, ms) signed transfer          -> result (a rename or a delete: answered OUT OF ORDER, by its id)
//	'W' transfer(8) offset(8) data           -> result (upload block written)
//	'C' signed commit                        -> result
//	'R' transfer(8) offset(8) n(4)           -> result | exactly the bytes (download)
//	'E' transfer(8)                          -> result | size(8) sha256(32) (download end, the service's own count)
//	'A' transfer(8) mode(1)                  -> result (abort: 1 delete the part, 2 keep it for a resume)
//	'L' folder                               -> result | opaque listing (the helper's bytes)
//	'K' signed clean                         -> result | n(1) result(1) x n (per part, in order)
//	'G' flags(1) number(4) newer(4, ms)      -> result | copy(4) and the reader's answer (copied.go: what was copied on
//	                                            this PC; answered OUT OF ORDER, by its id)
//
// service -> helper, each payload id(4) | ...:
//
//	'O' folder(2+) name(2+) size(8) offset(8) replace(1) base(2+)   open an upload (base: "" = none)
//	'M' folder(2+) name(2+) base(2+)                        make one folder level (Dir 3)
//	'W' offset(8) data                                      write
//	'F' sha256(32) replace(1)                               finish: re-open, hash, rename
//	'X' direction(1) mode(1)                                abort (closes; mode 1 deletes an upload's part)
//	'D' folder(2+) name(2+) size(8)                         open a download
//	'R' offset(8) n(4)                                      read
//	'L' folder(2+)                                          list -> volume(4) and the listing
//	'K' folder(2+) name(2+)                                 delete one old part
//
//	'Q' session(16) paste(4) what(1) name(2+) size(8)       open a paste's upload (cliphelp.go; so are these five)
//	'N' first(4) count(2) { name(2+) size(8) } x count      the files of the paste that 'B' puts, in pieces
//	'B' session(16) paste(4) what(1) count(4) mark(16)      put it on the user's clipboard
//	'E' mark(16)                                            empty the clipboard, if it still holds that
//	'Y' session(16) paste(4)                                delete the folder of one paste (0: of the session)
//	'S' keep(4, ms) count(2) { session(16) } count(2) { mark(16) }
//	                                                        what is nobody's: the clipboard, when it holds a mark of ours
//	                                                        that is not named, and the folders of sessions that are not
//	                                                        named, once they are older than keep (clipsweep.go)
//
// service -> the process that reads the clipboard for one copy and keeps what it read (copied.go):
//
//	'G' flags(1) number(4) newer(4, ms)                     read it -> number(4) kind(1) files(4) content
//	'J' offset(8) n(4)                                      bytes of the picture or the text it keeps
//
// service -> the one-shot process of a rename or a delete (act.go), id(4) | ...:
//
//	'Z' direction(1) flags(1) kind(1) size(8) written(8) id(8) listed(4) new(2+) folder(2+) name(2+)
//	    listed: the volume the folder was on when this session listed it, 0: it was not
//
// every answer: 'a' id(4) | result(1) | body
const (
	TTransfer = 'T'
	TWrite    = 'W'
	TCommit   = 'C'
	TRead     = 'R'
	TEndDown  = 'E'
	TAbort    = 'A'
	TList     = 'L'
	TClean    = 'K'
	TMkdir    = 'M'
	TAct      = 'X'
	TCopied   = 'G'
	TAnswer   = 'a'

	HOpen     = 'O'
	HWrite    = 'W'
	HFinish   = 'F'
	HAbort    = 'X'
	HOpenDown = 'D'
	HRead     = 'R'
	HList     = 'L'
	HClean    = 'K'
	HMkdir    = 'M'
	HAct      = 'Z'

	HClipOpen  = 'Q'
	HClipNames = 'N'
	HClipPut   = 'B'
	HClipEmpty = 'E'
	HClipClean = 'Y'
	HClipSweep = 'S'

	HCopied   = 'G'
	HCopyData = 'J'

	AbortDelete byte = 1
	AbortKeep   byte = 2
)

// The kinds of what was copied on this PC (copied.go).
const (
	CopyNone    byte = iota + 1 // nothing, not proven, or not for this person: one answer
	CopyFiles                   // files and folders, by their paths
	CopyPicture                 // size(8) sha256(32); its bytes are a download
	CopyText                    // the same
	CopyProgram                 // files that are only inside a program
	CopyOurs                    // a technician pasted it there through us
	CopyTooBig
	copyKinds = CopyTooBig
)

func appendStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

// ---- frames on the file connection (ingest <-> PC worker) ------------------
//
// On a pcctl connection in files mode (its own TCP connection on wg0, its own
// handshake transcript, so it can never be taken for a control connection).
// ingest -> PC:
//
//	'H' session(16)                          the first frame: which session
//	'T' signed transfer
//	'D' transfer(8) offset(8) data           an upload's bytes, in order
//	'C' signed commit
//	'A' transfer(8)                          stop it (the part is deleted)
//	'L' seq(8) folder(2+) tag(16)            list (tag: the browser's MAC)
//	'W' transfer(8) offset(8)                a download's bytes ingest passed on
//	'R' bps(4)                               the file rate
//	'K' signed clean
//
// PC -> ingest (fixed binary layouts; ingest parses nothing else):
//
//	'a' transfer(8) offset(8)                written to the PC's disk up to here
//	'p' transfer(8) paused(1) offset(8)      the PC is locked: paused / going on from offset
//	'd' transfer(8) offset(8) data           a download's bytes
//	'e' transfer(8) result(1) size(8) sha(32) the end, the PC's word
//	'l' seq(8) result(1) more(1) data        a listing, opaque, in pieces
//	'k' n(1) result(1) x n                   the clean list's answer, per part in order
const (
	FHello    = 'H'
	FTransfer = 'T'
	FData     = 'D'
	FCommit   = 'C'
	FAbort    = 'A'
	FList     = 'L'
	FWindow   = 'W'
	FRate     = 'R'
	FClean    = 'K'

	FAck     = 'a'
	FPaused  = 'p'
	FDown    = 'd'
	FEnd     = 'e'
	FListing = 'l'
	FCleaned = 'k'

	// DataMsg: file bytes per file-connection frame (under pcctl's 32 KiB).
	DataMsg = 16 * 1024
	// Window: the most bytes in flight unacknowledged, per transfer, in each
	// direction: it bounds ingest's and the edge's memory.
	Window = 4 << 20
	// AckEvery: how often ingest tells the app host (Progress) what the PC
	// acknowledged as WRITTEN.
	AckEvery = 1 << 20
	// TimeEvery: the PC acknowledges an upload every frame it wrote,
	// so ingest can time the relay -> PC direction (the round trip of each
	// frame, the age of the oldest unacknowledged one, the bytes delivered):
	// the measurement the controller needs. An older PC
	// acks every AckEvery; ingest then takes no reading at all from it
	// (perFrameAck) and the controller keeps the older pacing rule.
	TimeEvery = DataMsg
	EndLen    = 8 + 1 + 8 + 32
)
