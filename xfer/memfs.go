// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemFS is an in-memory stand-in for a Windows user's view of the disk, for
// the tests on Linux: drive volumes with a file system name and free space,
// network drives, junctions and 8.3 short names (an alias prefix that
// resolves to another path, as GetFinalPathNameByHandle would; an alias of
// exactly a file's path is a link planted in the folder, or with ShortNames
// an 8.3 name), directory HANDLES bound to the folder they opened
// (a swap of the folder's path afterwards changes nothing for them), parts
// held by their own handle, known
// folders, the Startup folders, folders the user may not write, and an
// antivirus that deletes a file when it is closed or on its first write.
// It is NOT a model of NTFS; it is what the helper's rules need to be seen
// to hold.
type MemFS struct {
	mu       sync.Mutex
	Volumes  map[byte]*Volume   // 'C' ...
	Mounted  map[string]*Volume // a lower-case folder where a volume without a letter begins
	Aliases  map[string]string
	KnownF   map[string]string
	StartF   []string
	ReadOnly []string // folders (and below) the user may not write
	// AVOnClose / AVOnWrite: a name (case-insensitive substring) the
	// "security software" deletes when the file is closed / on its first
	// write.
	AVOnClose, AVOnWrite string
	// WroteUnmarked counts first writes into a file that had no
	// Zone.Identifier stream yet (the mark comes before any data).
	WroteUnmarked int
	// ShortNames: the alias keys (lower case) that are 8.3 names, not links
	// (an 8.3 name resolves even where a link is not followed).
	ShortNames map[string]bool
	// OpenDirs, Renames: counters (assertions). NoFinalCheckForTest: a
	// mutation switch for the tests only (OpenRead without the by-handle check).
	OpenDirs, Renames   int
	NoFinalCheckForTest bool
	NoStreamsForTest    bool // a stream cannot be written, whatever the file system
	// WriteDelay (tests only): when set, each part write waits this
	// long first (a busy disk; the upload's ack waits for the write).
	WriteDelay func() time.Duration
	// Tags: a reparse tag on a folder or file (lower-case
	// path): a name surrogate (0xA0000003 a junction, 0xA000000C a symbolic
	// link) is a link, any other (OneDrive's 0x9000001A ...) a plain folder.
	// An Aliases entry that is no 8.3 name is a link too.
	Tags map[string]uint32
	// Blind (tests): the placeholder mode could not be set, as when
	// Windows refuses it: no entry and no handle shows a cloud tag.
	Blind bool
	// Recall: entries whose data is not on the disk (lower-case path).
	Recall map[string]bool
	// MadeFinalForTest: what a folder MakeDir made says its final path is (a
	// swap between the create and the check, which MemFS cannot make).
	MadeFinalForTest func(string) string
	// Act: what the renames, the deletes and the drives need (memact.go).
	Act MemAct
	// People (Profiles in rules_support.go, RunPlaces in rules_managed.go): whose profile is where, by SID;
	// nil: MemSID alone, in C:\Users\anna. PeopleErr: the list cannot be read.
	People    map[string]string
	PeopleErr error
	nextID    uint64
	// DirMod: a folder's own time in a list (lower-case path).
	DirMod map[string]time.Time

	files map[string]*memFile // key: lower(final path)
	dirs  map[string]string   // lower(final path) -> as created
}

type Volume struct {
	FS     string
	Free   uint64
	Total  uint64
	Remote bool
	// Removable: a stick. Full: a write fails, as when another program filled the disk.
	Removable, Full bool
	// USB: a disk connected by USB, whatever Removable says.
	USB bool
	// Serial: the volume's serial number (0: one made of its letter). NoSerial: it has none.
	Serial   uint32
	NoSerial bool
}

func (v *Volume) serial(k string) uint32 {
	switch {
	case v.NoSerial:
		return 0
	case v.Serial != 0:
		return v.Serial
	}
	return memVolume(k)
}

type memFile struct {
	path    string
	data    []byte
	streams map[string][]byte
	mod     time.Time
	reparse bool
	hidden  bool
	id      uint64
	// links: other names of the same file (hard links), beyond its own
	links int
	// record: what the FOLDER still says of it (Stale); nil: the truth
	record *memRecord
	// marked: a handle holds it with the delete mark, so nobody else opens it
	marked bool
}

type memRecord struct {
	size int64
	mod  time.Time
}

// Stale writes b into an existing file as through another of its hard links: the
// folder's record keeps the old size and time.
func (m *MemFS) Stale(p string, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[strings.ToLower(p)]
	f.record = &memRecord{int64(len(f.data)), f.mod}
	f.data, f.mod = append([]byte{}, b...), f.mod.Add(time.Hour)
}

func NewMemFS() *MemFS {
	m := &MemFS{Volumes: map[byte]*Volume{}, Aliases: map[string]string{}, KnownF: map[string]string{},
		ShortNames: map[string]bool{}, files: map[string]*memFile{}, dirs: map[string]string{},
		Tags: map[string]uint32{}, Recall: map[string]bool{}}
	return m
}

// Mkdir makes a folder (and its parents).
func (m *MemFS) Mkdir(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	parts := strings.Split(p, `\`)
	for i := 1; i <= len(parts); i++ {
		q := strings.Join(parts[:i], `\`)
		if len(q) == 2 {
			q += `\`
		}
		m.dirs[strings.ToLower(q)] = q
	}
}

// Put makes a file with content (setup only).
func (m *MemFS) Put(p string, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.newFile(p)
	f.data, f.mod = append([]byte{}, b...), time.Unix(1700000000, 0)
	m.files[strings.ToLower(p)] = f
}

// MarkReparse makes an existing file a reparse point (a symlink planted
// where a part would be).
func (m *MemFS) MarkReparse(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.files[strings.ToLower(p)]; f != nil {
		f.reparse = true
	}
}

// HardLink gives an existing file n more names elsewhere (setup only: a hard
// link planted by another local user).
func (m *MemFS) HardLink(p string, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.files[strings.ToLower(p)]; f != nil {
		f.links = n
	}
}

// Get returns a file's content and whether it exists (assertions).
func (m *MemFS) Get(p string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[strings.ToLower(p)]
	if f == nil {
		return nil, false
	}
	return append([]byte{}, f.data...), true
}

// Stream returns an alternate data stream of a file.
func (m *MemFS) Stream(p, s string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[strings.ToLower(p)]
	if f == nil {
		return nil, false
	}
	b, ok := f.streams[s]
	return b, ok
}

// Paths lists every file (assertions: nothing was written anywhere else).
func (m *MemFS) Paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, f := range m.files {
		out = append(out, f.path)
	}
	sort.Strings(out)
	return out
}

func (m *MemFS) final(p string) string {
	// longest alias prefix wins (a junction or an 8.3 name)
	best := ""
	for a := range m.Aliases {
		if under(p, a) && len(a) > len(best) {
			best = a
		}
	}
	if best != "" {
		p = m.Aliases[best] + p[len(best):]
	}
	return p
}

// leaf: what a name RELATIVE to an open directory resolves to: the
// directory handle is bound to the folder it opened, so an alias added for
// the folder's path afterwards (a swap) changes nothing; only an alias of
// exactly this entry (an 8.3 name of another file, a link planted in the
// folder) applies. follow=false: the reparse point itself (an 8.3 name still
// resolves: it is no reparse point).
func (m *MemFS) leaf(dir, name string, follow bool) (p string, link bool) {
	p = dir + `\` + name
	if t, ok := m.Aliases[p]; ok {
		if m.ShortNames[strings.ToLower(p)] || follow {
			return t, false
		}
		return p, true
	}
	for a, t := range m.Aliases { // case-insensitive, as NTFS
		if strings.EqualFold(a, p) {
			if m.ShortNames[strings.ToLower(a)] || follow {
				return t, false
			}
			return p, true
		}
	}
	return p, false
}

func (m *MemFS) Known(word string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.KnownF[word]; ok {
		return p, nil
	}
	return "", ErrNotFound
}

func (m *MemFS) Startup() []string { return m.StartF }

// OpenDir is the ONE call that takes a path: it resolves it as it is now.
func (m *MemFS) OpenDir(p string) (Dir, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.OpenDirs++
	f := m.final(p)
	if strings.HasPrefix(f, `\\`) {
		if _, ok := m.dirs[strings.ToLower(f)]; !ok {
			return nil, ErrNotFound
		}
		return &memDir{m: m, path: f, vol: &Volume{FS: "NTFS", Free: 1 << 40, Total: 1 << 40, Remote: true}}, nil
	}
	if _, ok := m.dirs[strings.ToLower(f)]; !ok {
		return nil, ErrNotFound
	}
	v := m.Volumes[strings.ToUpper(f[:1])[0]]
	for p, mv := range m.Mounted {
		if under(f, p) {
			v = mv
		}
	}
	if v == nil {
		return nil, ErrNotFound
	}
	return &memDir{m: m, path: strings.TrimRight(m.dirs[strings.ToLower(f)], `\`), vol: v}, nil
}

type memDir struct {
	m    *MemFS
	path string // bound at open: the handle's folder
	vol  *Volume
}

func (d *memDir) FinalPath() (string, error) {
	if len(d.path) == 2 {
		return d.path + `\`, nil
	}
	return d.path, nil
}

// Synced: the handle's folder carries a cloud-files tag
// (Tags, as on Windows the handle's own tag).
func (d *memDir) Synced() bool {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	return d.m.Blind || isCloudTag(d.m.Tags[strings.ToLower(d.path)])
}

// SyncedUnknown: as on Windows when the expose call is refused.
func (d *memDir) SyncedUnknown() bool {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	return d.m.Blind
}

func (d *memDir) Unfilled() bool {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	return d.m.Act.Unfilled[strings.ToLower(d.path)]
}
func (d *memDir) Volume() uint32     { return d.vol.serial(strings.ToLower(d.path)) }
func (d *memDir) Remote() bool       { return d.vol.Remote }
func (d *memDir) FileSystem() string { return d.vol.FS }
func (d *memDir) Removable() bool    { return d.vol.Removable }
func (d *memDir) USB() bool          { return d.vol.USB }
func (d *memDir) Free() (uint64, uint64, error) {
	return d.vol.Free, d.vol.Total, nil
}

func (d *memDir) writable() bool {
	for _, r := range d.m.ReadOnly {
		if under(d.path, r) {
			return false
		}
	}
	return true
}

func (d *memDir) Exists(name string) bool {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, link := d.m.leaf(d.path, name, false)
	if link {
		return true
	}
	_, f := d.m.files[strings.ToLower(p)]
	_, dir := d.m.dirs[strings.ToLower(p)]
	return f || dir
}

func (d *memDir) RealName(name string) (string, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, _ := d.m.leaf(d.path, name, false)
	f := d.m.files[strings.ToLower(p)]
	if f == nil {
		return "", ErrNotFound
	}
	return f.path[strings.LastIndexByte(f.path, '\\')+1:], nil
}

func (d *memDir) FileID(name string) (uint64, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, _ := d.m.leaf(d.path, name, true)
	f := d.m.files[strings.ToLower(p)]
	if f == nil {
		return 0, ErrNotFound
	}
	return f.id, nil
}

func (m *MemFS) newFile(path string) *memFile {
	m.nextID++
	return &memFile{path: path, streams: map[string][]byte{}, mod: time.Now(), id: m.nextID}
}

func (d *memDir) CreateNew(name string) (PartFile, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if !d.writable() {
		return nil, ErrDenied
	}
	p, link := d.m.leaf(d.path, name, false)
	if link {
		return nil, ErrExists // a link planted under that name: create-new never follows it
	}
	k := strings.ToLower(p)
	if _, ok := d.m.files[k]; ok {
		return nil, ErrExists
	}
	f := d.m.newFile(d.path + `\` + name)
	f.hidden = true
	d.m.files[k] = f
	return &memPart{d: d, f: f}, nil
}

func (d *memDir) OpenPart(name string, size int64) (PartFile, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, link := d.m.leaf(d.path, name, false)
	if link {
		return nil, ErrDenied
	}
	f := d.m.files[strings.ToLower(p)]
	if f == nil {
		return nil, ErrNotFound
	}
	if f.reparse || f.links != 0 {
		return nil, ErrDenied
	}
	if int64(len(f.data)) < size {
		return nil, ErrNotFound // the part is shorter than the offset: no resume
	}
	f.data = f.data[:size]
	return &memPart{d: d, f: f}, nil
}

func (d *memDir) OpenRead(name string) (ReadFile, int64, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, _ := d.m.leaf(d.path, name, true) // a download follows a link, as CreateFile does
	if d.m.Act.Used[strings.ToLower(p)] {
		return nil, 0, ErrInUse
	}
	f := d.m.files[strings.ToLower(p)]
	if f == nil {
		return nil, 0, ErrNotFound
	}
	if f.links != 0 {
		return nil, 0, ErrDenied // a file with a second name (a hard link)
	}
	if !d.m.NoFinalCheckForTest && !strings.EqualFold(f.path, d.path+`\`+name) {
		return nil, 0, ErrDenied // the opened file is not this folder's entry of that name
	}
	return &memReader{r: bytes.NewReader(append([]byte{}, f.data...))}, int64(len(f.data)), nil
}

func (d *memDir) RemovePart(name string) error {
	if !isPartName(name) {
		return ErrDenied
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, link := d.m.leaf(d.path, name, false)
	if link {
		return ErrDenied // never a reparse point
	}
	k := strings.ToLower(p)
	f := d.m.files[k]
	if f == nil {
		return ErrNotFound
	}
	if f.reparse || f.marked {
		return ErrDenied // never a reparse point; a marked one is its own handle's
	}
	delete(d.m.files, k)
	return nil
}

// Erase: as on Windows: an entry of this folder itself, a folder only while it is empty.
func (d *memDir) Erase(name string) error {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, link := d.m.leaf(d.path, name, false)
	k := strings.ToLower(p)
	if link {
		delete(d.m.Aliases, p)
		return nil
	}
	if f := d.m.files[k]; f != nil {
		if f.marked || d.m.Act.Used[k] {
			return ErrInUse
		}
		delete(d.m.files, k)
		return nil
	}
	if _, ok := d.m.dirs[k]; !ok {
		return ErrNotFound
	}
	for _, in := range []map[string]bool{keys(d.m.files), keys(d.m.dirs)} {
		for q := range in {
			if strings.HasPrefix(q, k+`\`) {
				return ErrNotEmpty
			}
		}
	}
	delete(d.m.dirs, k)
	return nil
}

func keys[V any](m map[string]V) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func (d *memDir) List(max int) ([]Entry, int, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	var es []Entry
	pre := strings.ToLower(d.path) + `\`
	link := func(k string) bool {
		t := d.m.Tags[k]
		return t != 0 && isNameSurrogate(t)
	}
	synced := func(k string) bool { return !d.m.Blind && isCloudTag(d.m.Tags[k]) }
	seen := map[string]bool{}
	for k, f := range d.m.files {
		if strings.HasPrefix(k, pre) && !strings.Contains(k[len(pre):], `\`) {
			said := memRecord{int64(len(f.data)), f.mod}
			if f.record != nil {
				said = *f.record
			}
			es = append(es, Entry{Name: f.path[len(pre):], Size: said.size, Modified: said.mod, Link: link(k), Cloud: d.m.Recall[k], Synced: synced(k),
				Written: decimal(winTime(said.mod)), ID: decimal(ItemFileID(d.vol.FS, uint32(f.id>>32), uint32(f.id)))})
			seen[k] = true
		}
	}
	for k, p := range d.m.dirs {
		if strings.HasPrefix(k, pre) && len(k) > len(pre) && !strings.Contains(k[len(pre):], `\`) {
			_, alias := d.m.Aliases[p]
			alias = alias && !d.m.ShortNames[k]
			id := d.m.dirID(k)
			es = append(es, Entry{Name: p[len(pre):], Dir: true, Modified: d.m.DirMod[k], Link: link(k) || alias, Cloud: d.m.Recall[k], Synced: synced(k),
				ID: decimal(ItemFileID(d.vol.FS, uint32(id>>32), uint32(id)))})
			seen[k] = true
		}
	}
	for a, t := range d.m.Aliases { // a junction or symbolic link in this folder
		k := strings.ToLower(a)
		if seen[k] || d.m.ShortNames[k] || !strings.HasPrefix(k, pre) || strings.Contains(k[len(pre):], `\`) {
			continue
		}
		_, dir := d.m.dirs[strings.ToLower(t)]
		es = append(es, Entry{Name: a[len(pre):], Dir: dir, Link: true})
	}
	sort.Slice(es, func(i, j int) bool { return es[i].Name < es[j].Name })
	if len(es) > max {
		return es[:max], len(es) - max, nil
	}
	return es, 0, nil
}

func (d *memDir) ReadItem(name string) (ItemInfo, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	k := strings.ToLower(d.path + `\` + name)
	if _, is := d.m.dirs[k]; is {
		return ItemInfo{Folder: true}, nil
	}
	f := d.m.files[k]
	if f == nil || d.m.Act.Unread[strings.ToLower(f.path)] {
		return ItemInfo{}, ErrNotFound
	}
	return ItemInfo{High: uint32(f.id >> 32), Low: uint32(f.id), Size: uint64(len(f.data)), Written: winTime(f.mod)}, nil
}

func (d *memDir) Close() {}

// OpenChild: relative, never followed.
func (d *memDir) OpenChild(name string) (Dir, Child, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, link := d.m.leaf(d.path, name, false)
	k := strings.ToLower(p)
	if t := d.m.Tags[k]; link || t != 0 && isNameSurrogate(t) {
		return nil, Child{Kind: ChildLink}, nil
	}
	if q, ok := d.m.dirs[k]; ok {
		q = strings.TrimRight(q, `\`)
		return &memDir{m: d.m, path: q, vol: d.vol}, Child{Kind: ChildFolder, RealName: q[strings.LastIndexByte(q, '\\')+1:]}, nil
	}
	if _, ok := d.m.files[k]; ok {
		return nil, Child{Kind: ChildFile}, nil
	}
	return nil, Child{}, ErrNotFound
}

// MakeDir: one level, relative, create-new; a link or any entry under the
// name is ErrExists (never followed, nothing made).
func (d *memDir) MakeDir(name string) (MadeDir, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if !d.writable() {
		return nil, ErrDenied
	}
	p, link := d.m.leaf(d.path, name, false)
	k := strings.ToLower(p)
	_, f := d.m.files[k]
	_, dir := d.m.dirs[k]
	if link || f || dir {
		return nil, ErrExists
	}
	np := d.path + `\` + name
	d.m.dirs[strings.ToLower(np)] = np
	return &memMade{memDir{m: d.m, path: np, vol: d.vol}}, nil
}

type memMade struct{ memDir }

func (m *memMade) FinalPath() (string, error) {
	if f := m.m.MadeFinalForTest; f != nil {
		return f(m.path), nil
	}
	return m.memDir.FinalPath()
}

// Undo: only while empty, by the folder this handle made.
func (m *memMade) Undo() error {
	m.m.mu.Lock()
	defer m.m.mu.Unlock()
	pre := strings.ToLower(m.path) + `\`
	for k := range m.m.files {
		if strings.HasPrefix(k, pre) {
			return ErrDenied // the folder is not empty
		}
	}
	for k := range m.m.dirs {
		if strings.HasPrefix(k, pre) {
			return ErrDenied
		}
	}
	delete(m.m.dirs, strings.ToLower(m.path))
	return nil
}

// Has: a folder exists at p (assertions).
func (m *MemFS) Has(p string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.dirs[strings.ToLower(p)]
	return ok
}

// memPart: a part by its own handle (the memFile itself, wherever its name).
type memPart struct {
	d      *memDir
	f      *memFile
	wrote  bool
	closed bool
	marked bool // MarkDelete: gone when it is closed
}

func (h *memPart) live() bool { return h.d.m.files[strings.ToLower(h.f.path)] == h.f }

func (h *memPart) WriteAt(b []byte, off int64) (int, error) {
	m := h.d.m
	if m.WriteDelay != nil {
		if d := m.WriteDelay(); d > 0 {
			time.Sleep(d)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !h.live() {
		return 0, ErrGone
	}
	if !h.wrote && m.AVOnWrite != "" && strings.Contains(strings.ToLower(h.f.path), strings.ToLower(m.AVOnWrite)) {
		delete(m.files, strings.ToLower(h.f.path))
		return 0, ErrGone
	}
	if h.d.vol.Full {
		return 0, ErrDiskFull
	}
	if !h.wrote && h.f.streams["Zone.Identifier"] == nil {
		m.WroteUnmarked++
	}
	h.wrote = true
	if need := off + int64(len(b)); int64(len(h.f.data)) < need {
		h.f.data = append(h.f.data, make([]byte, need-int64(len(h.f.data)))...)
	}
	copy(h.f.data[off:], b)
	return len(b), nil
}

func (h *memPart) ReadAt(b []byte, off int64) (int, error) {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	if !h.live() {
		return 0, ErrGone
	}
	return bytes.NewReader(h.f.data).ReadAt(b, off)
}

func (h *memPart) FinalPath() (string, error) {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	return h.f.path, nil
}

func (h *memPart) WriteStream(stream string, data []byte) error {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	if !h.live() {
		return ErrNotFound
	}
	if h.marked {
		return ErrDenied
	}
	if h.d.vol.FS != "NTFS" && h.d.vol.FS != "ReFS" || h.d.m.NoStreamsForTest {
		return ErrDenied
	}
	h.f.streams[stream] = append([]byte{}, data...)
	return nil
}

func (h *memPart) HasStream(stream string) bool {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	return h.live() && !h.marked && h.f.streams[stream] != nil
}

// Rename: by the handle, into the directory the part was made in; the
// target name resolves as NTFS resolves it (an 8.3 name is another file's).
func (h *memPart) Rename(to string, replace bool) error {
	m := h.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !h.live() {
		return ErrGone
	}
	if h.marked {
		return ErrDenied
	}
	tp, link := m.leaf(h.d.path, to, false)
	kt := strings.ToLower(tp)
	_, exists := m.files[kt]
	if (exists || link) && !replace {
		return ErrExists
	}
	if m.Act.Used[kt] {
		return ErrDenied // code 5, not 32
	}
	if link {
		delete(m.Aliases, tp) // replacing a link replaces the link, never its target
	}
	delete(m.files, kt)
	delete(m.files, strings.ToLower(h.f.path))
	h.f.path = h.d.path + `\` + to
	m.files[strings.ToLower(h.f.path)] = h.f
	m.Renames++
	return nil
}

func (h *memPart) ClearHidden() error {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	h.f.hidden = false
	return nil
}

func (h *memPart) Delete() error {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	if h.live() {
		delete(h.d.m.files, strings.ToLower(h.f.path))
	}
	return nil
}

// MarkDelete, ClearDelete: as on Windows (fs_windows.go): while marked no stream is opened and nothing is
// renamed, and Close removes the part. A test ends a helper by closing its part.
func (h *memPart) MarkDelete() error  { return h.mark(true) }
func (h *memPart) ClearDelete() error { return h.mark(false) }

func (h *memPart) mark(on bool) error {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	if !h.live() {
		return ErrGone
	}
	h.marked, h.f.marked = on, on
	return nil
}

func (h *memPart) ID() uint64 { return h.f.id }

func (h *memPart) Close() error {
	m := h.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !h.closed && h.marked && h.live() {
		delete(m.files, strings.ToLower(h.f.path))
	}
	if !h.closed && m.AVOnClose != "" && strings.Contains(strings.ToLower(h.f.path), strings.ToLower(m.AVOnClose)) && h.live() {
		delete(m.files, strings.ToLower(h.f.path))
	}
	h.closed = true
	return nil
}

// Hidden: whether a file carries the hidden attribute (assertions).
func (m *MemFS) Hidden(p string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[strings.ToLower(p)]
	return f != nil && f.hidden
}

type memReader struct{ r *bytes.Reader }

func (r *memReader) ReadAt(b []byte, off int64) (int, error) { return r.r.ReadAt(b, off) }
func (r *memReader) Close() error                            { return nil }

var _ io.ReaderAt = (*bytes.Reader)(nil)
