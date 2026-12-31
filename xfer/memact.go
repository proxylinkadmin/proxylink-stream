// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"strings"
	"time"
)

// What MemFS needs for the renames and deletes of act.go and for the drives: a
// scripted Windows. It is no model of the shell; Shell says what the shell did.

// MemAct is MemFS's part for actions. The zero value is a PC with a bin.
type MemAct struct {
	SID string // "" = MemSID
	// Bins, BinErr: what Bin answers ("nil": the bin is on, Windows' own limit).
	Bins   func(item string) BinState
	BinErr error
	// Shell is the second process (nil: MemFS.ShellDelete, a shell that works), once
	// it has found the item with the mark under the path as Windows reads it.
	Shell func(item string, limit time.Duration) CallerEnd
	// BeforeShell: what another program does before the second process looks.
	BeforeShell func()
	// Asked: how often the shell was called.
	Asked int
	// Used (lower-case paths): another program has the file open for writing.
	// An upload cannot replace it either: access denied, as we measured.
	Used map[string]bool
	// Lingers (lower-case paths): another program holds the item with delete
	// sharing, so an erased one stays until it lets go.
	Lingers map[string]bool
	// Unfilled (lower-case paths): a cloud folder whose list is not on this PC.
	Unfilled map[string]bool
	// Unread (lower-case paths): the file's own handle does not answer (ReadItem).
	Unread map[string]bool
	// RenameErr, EraseErr: what Windows answers instead of doing it.
	RenameErr, EraseErr error
	// Renamed: called after a rename (it changes what the handle then says).
	Renamed func(p string) string
	// HandleErr: the handle cannot be asked after the act.
	HandleErr error
	// Held: whether the last OpenAct held the folder; Uses: how items were opened.
	Held bool
	Uses []ItemUse

	DriveList []Drive
	Ask       func(root string) DriveInfo

	dirIDs  map[string]uint64 // by lower-case path, given out when first asked for
	pending map[uint64]bool
}

// MemSID: the user of a MemFS.
const MemSID = "S-1-5-21-1-2-3-1001"

func (m *MemFS) dirID(k string) uint64 {
	if m.Act.dirIDs == nil {
		m.Act.dirIDs = map[string]uint64{}
	}
	id := m.Act.dirIDs[k]
	if id == 0 {
		m.nextID++
		id = m.nextID
		m.Act.dirIDs[k] = id
	}
	return id
}

func (m *MemFS) pend(id uint64) {
	if m.Act.pending == nil {
		m.Act.pending = map[uint64]bool{}
	}
	m.Act.pending[id] = true
}

// winTime: a time as Windows keeps it.
func winTime(t time.Time) uint64 { return uint64(t.UnixNano()/100 + 116444736000000000) }

// Signed fills t's kind, size, time and id from what is on the disk, as a page
// that listed it would (tests).
func (m *MemFS) Signed(t Transfer, p string) Transfer {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := strings.ToLower(p)
	if f := m.files[k]; f != nil {
		t.Kind, t.ItemSize, t.ItemWritten, t.ItemID = KindFile, uint64(len(f.data)), winTime(f.mod), f.id
	} else if _, ok := m.dirs[k]; ok {
		t.Kind, t.ItemID = KindFolder, m.dirID(k)
	}
	return t
}

func (m *MemFS) OwnSID() (string, error) {
	if m.Act.SID != "" {
		return m.Act.SID, nil
	}
	return MemSID, nil
}

func (m *MemFS) Bin(item string) (BinState, error) {
	if m.Act.BinErr != nil {
		return BinState{}, m.Act.BinErr
	}
	if m.Act.Bins != nil {
		return m.Act.Bins(item), nil
	}
	return BinState{Root: item[:3], Fixed: true, Total: 200 << 30}, nil
}

// win32Reads: the path Windows makes of the text p: a dot at the end of a part and
// a space at the very end are not there.
func win32Reads(p string) string {
	parts := strings.Split(strings.TrimRight(p, " "), `\`)
	for i, c := range parts {
		parts[i] = strings.TrimSuffix(c, ".")
	}
	return strings.Join(parts, `\`)
}

func (m *MemFS) Recycle(item, mark string, limit time.Duration) CallerEnd {
	if f := m.Act.BeforeShell; f != nil {
		f()
	}
	item = win32Reads(item)
	m.mu.Lock()
	k := strings.ToLower(m.final(item))
	id := uint64(0)
	if f := m.files[k]; f != nil {
		id = f.id
	} else if _, ok := m.dirs[k]; ok {
		id = m.dirID(k)
	}
	if (ItemInfo{Volume: memVolume(k), High: uint32(id >> 32), Low: uint32(id)}).Mark() != mark {
		m.mu.Unlock()
		return CallerEnd{Gone: true, Code: notReached}
	}
	m.Act.Asked++
	sh := m.Act.Shell
	m.mu.Unlock()
	if sh != nil {
		return sh(item, limit)
	}
	return m.ShellDelete(item)
}

// memVolume: a volume's serial number, by the letter of a lower-case path.
func memVolume(k string) uint32 { return uint32(k[0]) }

// ShellDelete: the item goes to this user's bin, and the bin's note of it.
func (m *MemFS) ShellDelete(item string) CallerEnd {
	sid, _ := m.OwnSID()
	bin := item[:3] + `$Recycle.Bin\` + sid
	m.Mkdir(bin)
	m.Put(bin+`\$IABCDEF`, []byte("where it was"))
	m.Move(item, bin+`\$RABCDEF`)
	return CallerEnd{Gone: true}
}

// Move moves a file or a folder with all that is in it (the shell, or another
// program); open handles follow it.
func (m *MemFS) Move(from, to string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.moveLocked(from, to)
}

func (m *MemFS) moveLocked(from, to string) {
	k := strings.ToLower(from)
	move := func(p string) (string, bool) {
		if l := strings.ToLower(p); l == k || strings.HasPrefix(l, k+`\`) {
			return to + p[len(from):], true
		}
		return "", false
	}
	files, dirs, ids := map[string]*memFile{}, map[string]string{}, map[string]uint64{}
	for q, f := range m.files {
		if p, ok := move(f.path); ok {
			f.path, q = p, strings.ToLower(p)
		}
		files[q] = f
	}
	for q, d := range m.dirs {
		id := m.dirID(q)
		if p, ok := move(d); ok {
			d, q = p, strings.ToLower(p)
		}
		dirs[q], ids[q] = d, id
	}
	m.files, m.dirs, m.Act.dirIDs = files, dirs, ids
}

// Destroy: the item is deleted for good while our handle is open: it is marked,
// and gone from its folder (as Windows does with a file over the bin's limit).
func (m *MemFS) Destroy(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := strings.ToLower(p)
	if f := m.files[k]; f != nil {
		m.pend(f.id)
	} else if _, ok := m.dirs[k]; ok {
		m.pend(m.dirID(k))
	}
}

// LetGo: the program that held an erased item (Lingers) closes it.
func (m *MemFS) LetGo(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := strings.ToLower(p)
	delete(m.Act.Lingers, k)
	delete(m.files, k)
	delete(m.dirs, k)
	delete(m.Act.dirIDs, k)
}

func (m *MemFS) OpenAct(p string, hold bool) (ActDir, error) {
	d, err := m.OpenDir(p)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.Act.Held = hold
	m.mu.Unlock()
	return d.(*memDir), nil
}

func (d *memDir) Look(name string) (Look, error) {
	m := d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	p, link := m.leaf(d.path, name, false)
	k := strings.ToLower(p)
	id, real := uint64(0), p
	if f := m.files[k]; f != nil {
		id, real = f.id, f.path
	} else if q, ok := m.dirs[k]; ok {
		id, real = m.dirID(k), q
	} else if !link {
		return Look{}, ErrNotFound
	}
	if m.Act.pending[id] {
		return Look{}, ErrDenied // STATUS_DELETE_PENDING
	}
	return Look{RealName: lastPart(real), High: uint32(id >> 32), Low: uint32(id)}, nil
}

type memItem struct {
	d      *memDir
	info   ItemInfo
	id     uint64
	path   string // a link's: nothing else is known of it
	closed bool
}

func (d *memDir) OpenItem(name string, use ItemUse, _ bool) (Item, error) {
	m := d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Act.Uses = append(m.Act.Uses, use)
	p, link := m.leaf(d.path, name, false)
	k := strings.ToLower(p)
	if m.Act.Used[k] {
		return nil, ErrInUse
	}
	f := m.files[k]
	q, dir := m.dirs[k]
	if t := m.Tags[k]; t != 0 && isNameSurrogate(t) || f != nil && f.reparse {
		link = true
	}
	if link {
		_, to := m.dirs[strings.ToLower(m.final(p))]
		return &memItem{d: d, path: p, info: ItemInfo{Link: true, Folder: dir || to}}, nil
	}
	if !d.writable() {
		return nil, ErrDenied
	}
	i := &memItem{d: d}
	switch {
	case f != nil:
		i.id, i.path = f.id, f.path
		i.info = ItemInfo{Size: uint64(len(f.data)), Written: winTime(f.mod)}
	case dir:
		i.id, i.path = m.dirID(k), q
		i.info = ItemInfo{Folder: true}
	default:
		return nil, ErrNotFound
	}
	i.info.Volume, i.info.High, i.info.Low = memVolume(k), uint32(i.id>>32), uint32(i.id)
	return i, nil
}

func (i *memItem) Info() (ItemInfo, error) { return i.info, nil }

// now: the item's path, wherever it was moved to; "" when it is no more.
func (i *memItem) now() string {
	for _, f := range i.d.m.files {
		if f.id == i.id {
			return f.path
		}
	}
	for k, id := range i.d.m.Act.dirIDs {
		if p, ok := i.d.m.dirs[k]; ok && id == i.id {
			return p
		}
	}
	return ""
}

func (i *memItem) Path() (string, error) {
	m := i.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Act.HandleErr != nil && (m.Act.Asked > 0 || m.Renames > 0) {
		return "", m.Act.HandleErr
	}
	if i.info.Link {
		return i.path, nil
	}
	p := i.now()
	if m.Act.Renamed != nil && m.Renames > 0 {
		p = m.Act.Renamed(p)
	}
	if p == "" {
		return "", ErrNotFound
	}
	return p, nil
}

func (i *memItem) Pending() (bool, error) {
	m := i.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Act.pending[i.id], m.Act.HandleErr
}

func (i *memItem) emptyLocked() bool {
	pre := strings.ToLower(i.now()) + `\`
	for k := range i.d.m.files {
		if strings.HasPrefix(k, pre) {
			return false
		}
	}
	for k := range i.d.m.dirs {
		if strings.HasPrefix(k, pre) {
			return false
		}
	}
	return true
}

func (i *memItem) Empty() (bool, error) {
	i.d.m.mu.Lock()
	defer i.d.m.mu.Unlock()
	return i.emptyLocked() && !i.d.m.Act.Unfilled[strings.ToLower(i.now())], nil
}

func (i *memItem) Rename(to string) error {
	m := i.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Act.RenameErr != nil {
		return m.Act.RenameErr
	}
	p, link := m.leaf(i.d.path, to, false)
	k, old := strings.ToLower(p), i.now()
	_, f := m.files[k]
	_, d := m.dirs[k]
	if link || (f || d) && k != strings.ToLower(old) {
		return ErrExists
	}
	m.moveLocked(old, i.d.path+`\`+to)
	m.Renames++
	return nil
}

func (i *memItem) Erase() error {
	m := i.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.Act.EraseErr != nil:
		return m.Act.EraseErr
	case i.info.Folder && !i.emptyLocked():
		return ErrNotEmpty
	}
	m.pend(i.id)
	return nil
}

func (i *memItem) Close() {
	m := i.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if i.closed {
		return
	}
	i.closed = true
	if k := strings.ToLower(i.now()); m.Act.pending[i.id] && !m.Act.Lingers[k] {
		delete(m.files, k)
		delete(m.dirs, k)
		delete(m.Act.dirIDs, k)
	}
}

func (m *MemFS) Drives() ([]Drive, error) { return m.Act.DriveList, nil }

func (m *MemFS) AskDrive(root string) DriveInfo {
	if m.Act.Ask == nil {
		return DriveInfo{}
	}
	return m.Act.Ask(root)
}
