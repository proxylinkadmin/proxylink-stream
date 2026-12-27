// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

// What one answer of the PC means for the REST of a folder copy. The batch itself lives in the page (and its row in
// the ProxyLink server); this is the ONE table of the PC's words it acts on, written out
// with the result words so the
// page's and the ProxyLink server's copies answer the same rows.
//
//   - goes_on: about this file or folder only; the next one is sent (a
//     refused name, exists, differs, removed_by_security_software ...).
//     A folder that answers anything but ok or exists skips ITS subtree.
//   - pauses: the PC cannot take a write NOW (locked, a secure desktop, no
//     picture sent yet in this session, the hold after a secure desktop
//     (waiting_for_click), busy): no request is made and the batch asks again when
//     the gate opens, until locked_too_long. Never "not sent" for a short lock.
//   - stops: about the target, the session or the protocol (a bad
//     signature, another PC, a frame or MAC the PC refused, a transfer that
//     is not active: none of it is about the item), so every later request would
//     answer the same (and, on a PC with Controlled Folder Access, each
//     refused write is a toast on the customer's screen): the batch ends with
//     one sentence and everything not sent is listed as not sent.
//
// On the batch's own target folder, not_found, not_a_folder,
// folder_is_a_link, exists_under_another_name and path_too_long_for_windows
// stop too (every later request answers the same). folder_made_not_removed
// always stops: the folder moved under us between the create and the check,
// a race somebody is running.
//
// in_use is about one file, on the target too: the next one is sent. The
// other words of rename and delete (not_as_listed, folder_not_empty,
// no_recycle_bin, deleted_not_in_bin, too_big_for_bin, folder_partly_deleted)
// cannot answer anything a folder copy sends (version 3 names no batch): a PC
// that says one there is not speaking this protocol, so they stop it.
//
// denied (and helper_failed) is per item, except on the batch's own target
// folder, and three in a row stop the batch. Words name the
// possibility only ("Windows refused writing here; Controlled folder access
// may be on"), never as a fact.
type BatchAct byte

const (
	BatchGoesOn BatchAct = iota
	BatchPauses
	BatchStops
)

func (a BatchAct) String() string {
	return [...]string{"goes_on", "pauses", "stops"}[a]
}

// BatchRunMax: denied or helper_failed answers in a row that stop a batch.
const BatchRunMax = 3

// BatchEffect: the act for one answer, by itself (no run counted). onTarget:
// the answer is about the batch's own target folder (its make-folder, or a
// file directly in it).
func BatchEffect(r Result, onTarget bool) BatchAct {
	switch r {
	case Locked, WaitingForClick, Busy:
		return BatchPauses
	case NoRight, Expired, NoUser, LockedTooLong, SessionEnded, Revoked,
		DiskFull, NoMotW, UploadPlace, StartupFolder, NetworkPath,
		BadAuth, NotThis, BadFrame, BadMAC, NotActive, FolderLeft,
		NotAsListed, FolderNotEmpty, NoRecycleBin, DeletedNotInBin,
		TooBigForBin, FolderPartlyDeleted:
		return BatchStops
	case Denied, HelperFailed, NotFound, NotAFolder, FolderIsALink,
		ExistsUnderAnotherName, PathTooLong:
		if onTarget {
			return BatchStops
		}
	}
	return BatchGoesOn
}

// BatchStopper counts the runs that stop a batch. The zero value is ready.
type BatchStopper struct{ run int }

// Next: the act for the next answer of the batch, in order.
func (b *BatchStopper) Next(r Result, onTarget bool) BatchAct {
	a := BatchEffect(r, onTarget)
	switch {
	case a != BatchGoesOn:
		if a == BatchStops {
			b.run = 0
		}
		return a // a pause neither counts nor breaks a run
	case r == Denied || r == HelperFailed:
		if b.run++; b.run >= BatchRunMax {
			b.run = 0
			return BatchStops
		}
	default:
		b.run = 0
	}
	return BatchGoesOn
}
