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
	Volumes  map[byte]*Volume // 'C' ...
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
	// WriteDelay (tests only): when set, each part write waits this
	// long first (a busy disk; the upload's ack waits for the write).
	WriteDelay func() time.Duration
	nextID     uint64

	files map[string]*memFile // key: lower(final path)
	dirs  map[string]string   // lower(final path) -> as created
}

type Volume struct {
	FS     string
	Free   uint64
	Total  uint64
	Remote bool
}

type memFile struct {
	path    string
	data    []byte
	streams map[string][]byte
	mod     time.Time
	reparse bool
	hidden  bool
	id      uint64
}

func NewMemFS() *MemFS {
	m := &MemFS{Volumes: map[byte]*Volume{}, Aliases: map[string]string{}, KnownF: map[string]string{},
		ShortNames: map[string]bool{}, files: map[string]*memFile{}, dirs: map[string]string{}}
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
func (d *memDir) Remote() bool       { return d.vol.Remote }
func (d *memDir) FileSystem() string { return d.vol.FS }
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
	if f.reparse {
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
	f := d.m.files[strings.ToLower(p)]
	if f == nil {
		return nil, 0, ErrNotFound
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
	if f.reparse {
		return ErrDenied // never a reparse point
	}
	delete(d.m.files, k)
	return nil
}

func (d *memDir) List(max int) ([]Entry, int, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	var es []Entry
	pre := strings.ToLower(d.path) + `\`
	for k, f := range d.m.files {
		if strings.HasPrefix(k, pre) && !strings.Contains(k[len(pre):], `\`) {
			es = append(es, Entry{Name: f.path[len(pre):], Size: int64(len(f.data)), Modified: f.mod})
		}
	}
	for k, p := range d.m.dirs {
		if strings.HasPrefix(k, pre) && len(k) > len(pre) && !strings.Contains(k[len(pre):], `\`) {
			es = append(es, Entry{Name: p[len(pre):], Dir: true})
		}
	}
	sort.Slice(es, func(i, j int) bool { return es[i].Name < es[j].Name })
	if len(es) > max {
		return es[:max], len(es) - max, nil
	}
	return es, 0, nil
}

func (d *memDir) Close() {}

// memPart: a part by its own handle (the memFile itself, wherever its name).
type memPart struct {
	d      *memDir
	f      *memFile
	wrote  bool
	closed bool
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
	if h.d.vol.FS != "NTFS" && h.d.vol.FS != "ReFS" {
		return ErrDenied
	}
	h.f.streams[stream] = append([]byte{}, data...)
	return nil
}

func (h *memPart) HasStream(stream string) bool {
	h.d.m.mu.Lock()
	defer h.d.m.mu.Unlock()
	return h.live() && h.f.streams[stream] != nil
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
	tp, link := m.leaf(h.d.path, to, false)
	kt := strings.ToLower(tp)
	_, exists := m.files[kt]
	if (exists || link) && !replace {
		return ErrExists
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

func (h *memPart) ID() uint64 { return h.f.id }

func (h *memPart) Close() error {
	m := h.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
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
