// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unicode"
)

// known:drives, the list of local drives.

// drivesWait: for ALL drives together.
const drivesWait = 2 * time.Second

const (
	DriveFixed     = "fixed"
	DriveRemovable = "removable"
	DriveOptical   = "optical"
	DriveNetwork   = "network"

	driveEmpty  = "empty"
	driveLocked = "locked"
)

// DriveFS is what the drives' list needs from the platform (the helper's FS may
// have it).
type DriveFS interface {
	// Drives: the letters and their kinds, without touching any drive. A SUBST
	// drive is not among them: it is a name for a folder and never opens.
	Drives() ([]Drive, error)
	// AskDrive reads one drive's label and sizes. It may block for long.
	AskDrive(root string) DriveInfo
}

type Drive struct {
	Root string // "C:\"
	Kind string
}

type DriveInfo struct {
	Label       string
	Size, Free  uint64
	Known       bool   // Size and Free were read
	Unavailable string // driveEmpty, driveLocked or ""
}

// driveEntry: size and free are pointers, because 0 free bytes is a value.
type driveEntry struct {
	Name  string  `json:"n"`
	Label string  `json:"v,omitempty"`
	Kind  string  `json:"t"`
	Size  *uint64 `json:"s,omitempty"`
	Free  *uint64 `json:"f,omitempty"`
	Why   string  `json:"x,omitempty"`
}

// driveAsks remembers which drives still owe an answer to an earlier list, so a
// drive that hangs costs one goroutine and not one for each refresh.
type driveAsks struct {
	mu   sync.Mutex
	busy map[string]bool
}

func (a *driveAsks) begin(root string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy[root] {
		return false
	}
	if a.busy == nil {
		a.busy = map[string]bool{}
	}
	a.busy[root] = true
	return true
}

func (a *driveAsks) end(root string) {
	a.mu.Lock()
	delete(a.busy, root)
	a.mu.Unlock()
}

// list asks every drive but the network ones side by side and waits for all of
// them together. A drive that has not answered is listed by its letter and kind,
// with no reason: nobody knows that it is empty.
func (a *driveAsks) list(fs DriveFS, wait time.Duration) ([]driveEntry, error) {
	ds, err := fs.Drives()
	if err != nil {
		return nil, err
	}
	type answer struct {
		i    int
		info DriveInfo
	}
	out := make([]driveEntry, len(ds))
	got := make(chan answer, len(ds)) // room for every late one
	asked := 0
	for i, d := range ds {
		out[i] = driveEntry{Name: d.Root, Kind: d.Kind}
		if d.Kind == DriveNetwork {
			out[i].Why = DriveNetwork
			continue
		}
		if !a.begin(d.Root) {
			continue
		}
		asked++
		go func() {
			info := fs.AskDrive(d.Root)
			a.end(d.Root)
			got <- answer{i, info}
		}()
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	for ; asked > 0; asked-- {
		select {
		case g := <-got:
			e := &out[g.i]
			e.Label, e.Why = cleanLabel(g.info.Label), g.info.Unavailable
			if g.info.Known {
				e.Size, e.Free = &g.info.Size, &g.info.Free
			}
		case <-t.C:
			return out, nil
		}
	}
	return out, nil
}

// cleanLabel: somebody else's text (a stick's label) as one short line.
func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 32 {
		s = strings.TrimSpace(string(r[:32]))
	}
	return s
}

func (h *helperState) listDrives() (Result, []byte) {
	fs, ok := h.fs.(DriveFS)
	if !ok {
		return Fields, nil
	}
	es, err := h.asks.list(fs, drivesWait)
	if err != nil {
		return HelperFailed, nil
	}
	b, _ := json.Marshal(struct {
		E []driveEntry `json:"e"`
	}{es})
	return OK, b
}
