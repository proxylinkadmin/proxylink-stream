// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"errors"
	"time"
)

// A folder with something in it, to the bin whole.
// Managed PCs only, and only with FlagWhole: the person read the folder's name and how many
// items are in it. Without the flag the answer stays folder_not_empty, so a page that took
// the folder for an empty one deletes nothing it did not name.
//
// Windows moves a folder to the bin as ONE item. What can destroy it is the bin's limit:
// what is over it is deleted for good. So everything in it is added up first, by handles
// and never through a link. Then the shell is asked as for a file. If the folder is still
// at its place afterwards, it is counted once more: "still there" does not say that all of
// it is.
//
// folder_not_empty also stands for "the PC cannot know what is in it": something in it is a
// sync engine's (a delete may be told to the cloud), or it has
// too much to be counted in time.

const (
	// countMax: how long adding up may take before the shell is asked; with recycleMax after
	// it the action still ends in time.
	countMax = 5 * time.Second
	// countEnd: from the start of this process, the end of the second count.
	countEnd = 28 * time.Second
	// countDeep: folders below the folder; each level holds a handle while it is looked at.
	countDeep = 256
	// countList: the entries of one folder that are taken into memory.
	countList = 200000
)

// treeSum: what is in a folder: items at every depth, and the files' stated sizes.
type treeSum struct{ items, bytes uint64 }

// sum: what is in the action's folder now. Every handle is closed when it returns: the
// shell cannot move a folder in which something is open.
func (a *actor) sum(d ActDir, until time.Time) (s treeSum, r Result) {
	c, info, err := d.OpenChild(a.t.Name)
	if err != nil {
		return s, mapErr(err)
	}
	if info.Kind != ChildFolder || c == nil {
		return s, NotAsListed
	}
	defer c.Close()
	return s, s.add(c, until, countDeep)
}

func (s *treeSum) add(d Dir, until time.Time, deep int) Result {
	if deep == 0 || !time.Now().Before(until) {
		return FolderNotEmpty
	}
	es, more, err := d.List(countList)
	switch {
	case errors.Is(err, ErrDenied):
		return Denied
	case err != nil, more > 0, d.Unfilled(), d.Synced(), d.SyncedUnknown():
		return FolderNotEmpty
	}
	// the folder's record of a file can be old, and a size too small would pass the limit: so
	// every file by its own handle, or nobody knows how much it is
	if _, all := ReadAgain(d, es, time.Until(until)); !all {
		return FolderNotEmpty
	}
	for _, e := range es {
		if e.Cloud || e.Synced {
			return FolderNotEmpty
		}
		s.items++
		switch {
		case e.Link: // it goes as it is; what it leads to stays
		case e.Dir:
			c, info, err := d.OpenChild(e.Name)
			if errors.Is(err, ErrDenied) {
				return Denied
			}
			if err != nil || info.Kind != ChildFolder || c == nil {
				if c != nil {
					c.Close()
				}
				return FolderNotEmpty // it changed under our eyes
			}
			r := s.add(c, until, deep-1)
			c.Close()
			if r != OK {
				return r
			}
		case e.Size > 0:
			s.bytes += uint64(e.Size)
		}
	}
	return OK
}

// stillWhole: the folder is still at its place and r would say that nothing was done. That
// is true only when everything in it is there too.
func (a *actor) stillWhole(d ActDir, before treeSum, r Result) Result {
	now, res := a.sum(d, a.began.Add(countEnd))
	switch {
	case res != OK:
		return HelperFailed // nobody knows
	case now != before:
		return FolderPartlyDeleted
	}
	return r
}
