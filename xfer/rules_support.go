// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// What the support program does otherwise than a managed PC (rules_managed.go is the
// other half; no program holds both, and nothing sent to it can change which it has).
// The service and the helper, or the process of an action, each look for themselves:
//
//   - no resume, no clean list, no delete for good and none of a full folder: the word is
//     fields. An upload
//     that did not end is deleted, by the ends of ends_support.go;
//   - a download takes no file that Explorer reads when it shows a folder: explorer_file;
//   - nothing in the profile of another person, wherever a path was typed: denied. It is
//     judged on the RESOLVED path, in every folder that is opened (judge), so a junction,
//     an 8.3 name and a known folder that leads there change nothing. Windows' own rights
//     do not do this alone: they give an administrator every profile, and a permission
//     that somebody once took in Explorer stays;
//   - nothing for SYSTEM and the service accounts, whatever token the helper was given, and
//     nothing on a share of this same PC, where the profile rule sees no profile.
const supportRules = true

// refusedHere: what this program never does, whoever signed it.
func refusedHere(t Transfer) Result {
	if _, _, clip := ClipFolder(t.Folder); clip {
		return Fields // files on the clipboard are for managed PCs: nothing here would clean up after them
	}
	switch {
	case t.Dir == Down:
		return downloadName(t.Name)
	case t.Dir == Up && (t.Offset != 0 || t.ResumeOf != 0), t.Dir == Delete && t.Flags != 0:
		return Fields
	}
	return OK
}

// downloadName: the Explorer half of an upload's rule: the file goes
// to the technician's PC, where nobody of ours has decided anything.
func downloadName(n string) Result {
	if explorerFile(strings.ToUpper(n)) {
		return ExplorerFile
	}
	return OK
}

// ---- the names and places of an upload: the strict table ------------------------
//
// Remote Support: only Downloads, Desktop and Documents. A
// managed PC had the same table up to 0.1.3; its own is in rules_managed.go since. The two
// are held by a fixture each (testdata/names.json is this one's), and this one's rows are
// byte for byte those of 0.1.3.

// takesUnmarked: no disk takes a file without the internet mark.
func takesUnmarked(Dir) bool { return false }

// spareRoom: the same on every disk.
func spareRoom(_ Dir, total uint64) uint64 { return spare(total) }

// elsewhereWord: an absolute path is no place for a change.
const elsewhereWord = RefUploadPlace

// explorerExts: Explorer reads these when the folder is shown, and an icon or target of
// \\host\x makes the PC authenticate to that host; the Desktop is always shown.
// They include the four theme and web-shortcut names.
var explorerExts = []string{".URL", ".LNK", ".SCF", ".LIBRARY-MS", ".SEARCHCONNECTOR-MS",
	".THEME", ".THEMEPACK", ".DESKTOPTHEMEPACK", ".WEBSITE"}

// loadedExts: "a file another program loads by
// name without the user choosing it". An installer the user starts in
// Downloads loads a DLL beside it; an .exe reads its .config, .manifest and
// .local; a DirectShow filter (.ax), a codec (.acm), an input method (.ime),
// a telephony provider (.tsp) and a resource library (.rll) are LoadLibrary
// targets too.
var loadedExts = []string{".DLL", ".OCX", ".CPL", ".DRV", ".SYS", ".MUI", ".AX", ".ACM", ".IME", ".TSP", ".RLL", ".LOCAL", ".MANIFEST", ".CONFIG"}

// short3: the refused THREE-letter extensions. Windows gives "x.dllx" the
// 8.3 alias X~1.DLL, which a "*.dll" enumeration finds, so an extension that
// BEGINS with one of these is refused like the extension itself.
var short3Explorer = []string{"URL", "LNK", "SCF"}
var short3Loaded = []string{"DLL", "OCX", "CPL", "DRV", "SYS", "MUI", "ACM", "IME", "TSP", "RLL"}

// refusedKind: the Explorer-file rule and the loaded-by-name class. Case per character,
// as isPartName.
func refusedKind(n string) string {
	u := strings.ToUpper(n)
	if explorerFile(u) {
		return RefExplorerFile
	}
	ext := extOf(u)
	for _, e := range loadedExts {
		if strings.HasSuffix(u, e) {
			return RefLoadedFile
		}
	}
	for _, e := range short3Loaded {
		if strings.HasPrefix(ext, e) {
			return RefLoadedFile
		}
	}
	return ""
}

// extOf: after the LAST dot, without it; "" when there is none.
func extOf(u string) string {
	if i := strings.LastIndexByte(u, '.'); i >= 0 {
		return u[i+1:]
	}
	return ""
}

// explorerFile: u (upper-cased) names a file Explorer reads when it shows the folder.
func explorerFile(u string) bool {
	if u == "DESKTOP.INI" {
		return true
	}
	for _, e := range explorerExts {
		if strings.HasSuffix(u, e) {
			return true
		}
	}
	for _, e := range short3Explorer {
		if strings.HasPrefix(extOf(u), e) {
			return true
		}
	}
	return false
}

// elsewhere: a resolved folder outside the three known ones, or in the profile's AppData
// through whatever known folder it is reached (Documents redirected to the profile's root
// makes known:documents\AppData a path inside a known folder; its
// Local\Microsoft\WindowsApps is on the PATH and programs load from Local\Programs).
// Compared on the resolved AppData folders and on <profile>\AppData.
func (h *helperState) elsewhere(fp string, inside bool) Result {
	if !inside {
		return UploadPlace
	}
	for _, root := range h.appData() {
		if under(fp, root) {
			return UploadPlace
		}
	}
	return OK
}

// holdsRunPlace: nothing more: a change stays in this person's three folders, outside AppData
// (elsewhere), and away from other people's profiles (holdsForeign).
func (h *helperState) holdsRunPlace(string) Result { return OK }

// Profiles: whose folders are where, each as Windows' list names it and as it resolves.
type Profiles struct {
	Own, Others []string
	Users       []string // the folder new profiles are made in ("C:\Users")
	Public      []string
}

// profileFS: a platform that can say whose profiles are where. One that cannot gives no
// files at all.
type profileFS interface {
	OwnSID() (string, error)
	Profiles() (Profiles, error)
	// WhereIs: where p leads, as far as this user can see; p itself need not exist or open.
	WhereIs(p string) string
	// ThisPC: the names and the addresses other PCs reach this one by.
	ThisPC() (names []string, addrs []netip.Addr, err error)
}

// lastProfiles: the list as this process read it a moment ago. An upload asks for it twice
// and a folder's copy for each file, and Windows takes some milliseconds for it.
type lastProfiles struct {
	p  Profiles
	at time.Time
}

// profilesFor: somebody may sign in for the first time meanwhile. Their folder is refused
// from its first moment all the same, being in the users' folder and on no list.
const profilesFor = time.Second

// profiles: a list that cannot be read is never remembered.
func (h *helperState) profiles() (Profiles, Result) {
	if !h.people.at.IsZero() && time.Since(h.people.at) < profilesFor {
		return h.people.p, OK
	}
	fs, ok := h.fs.(profileFS)
	if !ok {
		return Profiles{}, HelperFailed
	}
	if sid, err := fs.OwnSID(); err != nil || sid == "" || serviceSIDs[sid] {
		return Profiles{}, HelperFailed
	}
	p, err := fs.Profiles()
	if err != nil || len(p.Own) == 0 || len(p.Users) == 0 {
		return Profiles{}, HelperFailed
	}
	h.people = lastProfiles{p, time.Now()}
	return p, OK
}

func (h *helperState) profilesRead() Result {
	_, r := h.profiles()
	return r
}

// foreign: a folder's resolved path is not in another person's profile. The nearest
// profile above it counts, the person's own where two are the same folder. A folder in
// the users' folder that is on no list (a profile Windows forgot, "Default") is nobody's
// here, so it is refused too; the users' folder itself can be looked at.
func (h *helperState) foreign(final string) Result {
	p, r := h.profiles()
	if r != OK {
		return r
	}
	mine := max(deepest(final, p.Own, sameCase), deepest(final, p.Public, sameCase))
	switch {
	case deepest(final, p.Others, alike) > mine:
		return Denied
	case mine > 0:
		return OK
	}
	for _, u := range p.Users {
		if within(final, u, alike) && !within(u, final, sameCase) {
			return Denied
		}
	}
	return OK
}

// foreignDir: foreign, for a folder that is open.
func (h *helperState) foreignDir(d Dir) Result {
	final, err := d.FinalPath()
	if err != nil {
		return HelperFailed
	}
	return h.foreign(final)
}

// holdsForeign: the folder p does not contain another person's profile either (a rename
// or a delete would take it along).
func (h *helperState) holdsForeign(p string) Result {
	if r := h.foreign(p); r != OK {
		return r
	}
	all, r := h.profiles()
	if r != OK {
		return r
	}
	for _, o := range all.Others {
		if within(o, p, alike) {
			return Denied
		}
	}
	return OK
}

// notOpened: the word for a folder that did not open. In another person's profile it is
// denied whether the folder exists or not, so a refusal tells nothing of what is there. So
// it is with a share of this same PC, which is network_path either way.
func (h *helperState) notOpened(path string, err error) Result {
	if r := h.profilesRead(); r != OK {
		return r
	}
	r := OK
	if strings.HasPrefix(path, `\\`) { // a company's share is nobody's profile, and its server is not asked again
		r = h.ownShare(path)
	} else {
		r = h.foreign(h.fs.(profileFS).WhereIs(path))
	}
	if r != OK {
		return r
	}
	return mapErr(err)
}

// Go and Windows do not agree on every letter's other case: "İ" becomes "i" in Go's lower
// case and "ı" becomes "I" in its upper case, and Windows keeps each of them apart from "i".
// So what is the person's own must be the same in both, and what is another's in one: a
// name in doubt is refused.
func sameCase(a, b string) bool {
	return strings.ToUpper(a) == strings.ToUpper(b) && strings.ToLower(a) == strings.ToLower(b)
}

func alike(a, b string) bool {
	return strings.ToUpper(a) == strings.ToUpper(b) || strings.ToLower(a) == strings.ToLower(b)
}

// within: p is root or inside it, each part of the path compared by same.
func within(p, root string, same func(a, b string) bool) bool { return depthIn(p, root, same) > 0 }

// depthIn: how many parts root has, when p is in it; else 0.
func depthIn(p, root string, same func(a, b string) bool) int {
	if root == "" {
		return 0
	}
	ps, rs := strings.Split(strings.TrimRight(p, `\`), `\`), strings.Split(strings.TrimRight(root, `\`), `\`)
	if len(ps) < len(rs) {
		return 0
	}
	for i := range rs {
		if !same(ps[i], rs[i]) {
			return 0
		}
	}
	return len(rs)
}

// deepest: the parts of the deepest root p is in, 0 for none.
func deepest(p string, roots []string, same func(a, b string) bool) (n int) {
	for _, r := range roots {
		n = max(n, depthIn(p, r, same))
	}
	return n
}

// ownShare: a known folder may lie on a company's share, but not on a share of this same
// PC: its path says nothing of whose profile is behind it. An alias that only the network's
// name server knows cannot be seen here.
func (h *helperState) ownShare(final string) Result {
	fs, ok := h.fs.(profileFS)
	if !ok {
		return HelperFailed
	}
	names, addrs, err := fs.ThisPC()
	if err != nil {
		return HelperFailed
	}
	server, _, _ := strings.Cut(strings.TrimPrefix(final, `\\`), `\`)
	if !strings.HasPrefix(final, `\\`) || thisPC(server, names, addrs) {
		return NetworkPath
	}
	return OK
}

// thisPC: the server of a share is the PC with these names and addresses. One that is
// written as an address in a way we cannot read counts too. Of a name only the part before
// the first dot is compared: a router gives the PC an ending of its own (annas-pc.home,
// .lan, .fritz.box) that no list here knows. The price: a company's server with this PC's
// short name in another domain is refused.
func thisPC(server string, names []string, addrs []netip.Addr) bool {
	server, _, _ = strings.Cut(strings.ToLower(server), "@") // "server@SSL@8443", a web folder
	server = strings.TrimRight(server, ".")
	if server == "" || server == "localhost" || strings.HasSuffix(server, ".localhost") {
		return true
	}
	text := server
	if v6, ok := strings.CutSuffix(server, ".ipv6-literal.net"); ok { // "fe80--1s4": Windows' way to write one in a path
		v6, _, _ = strings.Cut(v6, "s")
		text = strings.ReplaceAll(v6, "-", ":")
	}
	if a, err := netip.ParseAddr(strings.Trim(text, "[]")); err == nil {
		a = a.Unmap().WithZone("")
		if a.IsLoopback() || a.IsUnspecified() {
			return true
		}
		for _, b := range addrs {
			if a == b.Unmap().WithZone("") {
				return true
			}
		}
		return false
	}
	last := server[strings.LastIndexByte(server, '.')+1:]
	if _, err := strconv.ParseUint(last, 0, 64); err == nil || text != server || strings.Contains(server, ":") {
		return true
	}
	short, _, _ := strings.Cut(server, ".")
	for _, n := range names {
		if n, _, _ = strings.Cut(n, "."); n != "" && alike(short, n) {
			return true
		}
	}
	return false
}

// doMore: hHasPart.
func (h *helperState) doMore(typ byte, r *reader) (Result, []byte) {
	if typ != hHasPart {
		return BadFrame, nil
	}
	folder, name := str(r), str(r)
	if r.bad || len(r.b) != 0 || CheckName(name) != "" {
		return BadFrame, nil
	}
	d, res := h.resolve(folder)
	if res != OK {
		return res, nil
	}
	defer d.Close()
	if d.Exists(name + PartSuffix) {
		return OK, nil
	}
	return NotFound, nil
}

// Profiles of a MemFS: People (memfs.go), or one person, C:\Users\anna.
func (m *MemFS) Profiles() (p Profiles, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.PeopleErr != nil {
		return p, m.PeopleErr
	}
	people := m.People
	if people == nil {
		people = map[string]string{MemSID: `C:\Users\anna`}
	}
	sid := m.Act.SID
	if sid == "" {
		sid = MemSID
	}
	both := func(q string) []string { return []string{q, m.final(q)} }
	for who, at := range people {
		if who == sid {
			p.Own = append(p.Own, both(at)...)
		} else {
			p.Others = append(p.Others, both(at)...)
		}
	}
	p.Users, p.Public = both(`C:\Users`), both(`C:\Users\Public`)
	return p, nil
}

func (m *MemFS) WhereIs(p string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.final(p)
}

// ThisPC of a MemFS: one PC of the documentation's.
func (m *MemFS) ThisPC() ([]string, []netip.Addr, error) {
	return []string{"ANNAS-PC", "annas-pc.example.test"}, []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}, nil
}
