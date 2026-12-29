// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// Findings from a Windows test machine. The Windows
// calls cannot run here; what can is held: the pure parts (parseReparse,
// linkTarget, splitWinPath, localDevice), the error mapping, the clean list,
// and the source of fs_windows.go (each of these tests failed before its fix).

func winSrc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("fs_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	// comments out: the rules are about calls
	return regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(string(b), "")
}

// funcBody: the source of one function of fs_windows.go.
func funcBody(t *testing.T, s, sig string) string {
	t.Helper()
	i := strings.Index(s, sig)
	if i < 0 {
		t.Fatalf("%s not found", sig)
	}
	j := strings.Index(s[i:], "\n}\n")
	return s[i : i+j]
}

// Both stream opens share DELETE (the part is held with DELETE
// access; NTFS checks delete sharing across a file's streams), and the
// folder is never opened MAXIMUM_ALLOWED (every rename by handle was a
// sharing violation with it).
func TestStreamSharesDeleteAndFolderIsReadOnly(t *testing.T) {
	s := winSrc(t)
	for _, f := range []string{"func (w *winPart) WriteStream(", "func (w *winPart) HasStream("} {
		if b := funcBody(t, s, f); !strings.Contains(b, "FILE_SHARE_DELETE") {
			t.Errorf("%s: the stream open does not share DELETE: no_mark_of_the_web on Windows", f)
		}
	}
	if strings.Contains(s, "MAXIMUM_ALLOWED") {
		t.Error("a folder opened MAXIMUM_ALLOWED: the rename by handle fails on Windows")
	}
	if b := funcBody(t, s, "func openByPath("); !strings.Contains(b, "windows.GENERIC_READ") {
		t.Error("openByPath is not GENERIC_READ")
	}
	if b := funcBody(t, s, "func (fs WinFS) walk("); !strings.Contains(b, "access = windows.GENERIC_READ") {
		t.Error("the walk's last component is not GENERIC_READ")
	}
}

// The rename buffer is never under sizeof(FILE_RENAME_INFORMATION).
func TestRenameBufferAtLeast24(t *testing.T) {
	s := winSrc(t)
	if !regexp.MustCompile(`renameInfoMin\s*=\s*24`).MatchString(s) {
		t.Error("renameInfoMin is not 24")
	}
	if b := funcBody(t, s, "func (w *winPart) Rename("); !strings.Contains(b, "max(renameInfoMin,") {
		t.Error("the rename buffer is not padded to renameInfoMin: a one-character name fails")
	}
}

// The kernel never follows a link. Every NtCreateFile of a NAME (all but
// the two stream opens, relative to the part's own handle) carries
// FILE_OPEN_REPARSE_POINT; OpenDir does not hand its path to CreateFile; the
// one CreateFile (openByPath) is called only by walk, for a local root or
// the user's redirected known folder.
func TestNoOpenFollowsALink(t *testing.T) {
	s := winSrc(t)
	calls := regexp.MustCompile(`(?s)ntOpen\((.*?)\)\n`).FindAllStringSubmatch(s, -1)
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c[1], "root windows.Handle") { // the definition
			continue
		}
		n++
		if strings.Contains(c[1], `":"+stream+":$DATA"`) {
			continue
		}
		if !strings.Contains(c[1], "FILE_OPEN_REPARSE_POINT") {
			t.Errorf("an open that follows a link: ntOpen(%s)", c[1])
		}
	}
	if n < 9 {
		t.Fatalf("only %d ntOpen calls found: the pattern is broken", n)
	}
	if strings.Count(s, "windows.CreateFile(") != 1 || !strings.Contains(funcBody(t, s, "func openByPath("), "windows.CreateFile(") {
		t.Error("CreateFile outside openByPath")
	}
	if strings.Count(s, "openByPath(") != 3 { // the definition and walk's two
		t.Errorf("openByPath called %d times", strings.Count(s, "openByPath(")-1)
	}
	if b := funcBody(t, s, "func (fs WinFS) OpenDir("); strings.Contains(b, "CreateFile") || !strings.Contains(b, "fs.walk(") {
		t.Error("OpenDir does not walk")
	}
	w := funcBody(t, s, "func (fs WinFS) walk(")
	for _, need := range []string{"readLink(h)", "linkTarget(", "isNameSurrogate(tag)", "maxLinkHops", "ErrRemote", "localRoot(", "redirectedBase("} {
		if !strings.Contains(w, need) {
			t.Errorf("walk lacks %s", need)
		}
	}
	// the redirected base never decides a link: below it no link is followed
	if !regexp.MustCompile(`if remote \{\s*windows.CloseHandle\(h\)\s*return 0, ErrRemote`).MatchString(w) {
		t.Error("a link below a redirected share is not refused")
	}
}

// The support program asks for the letter the person's process would open, their own before the PC's.
func TestTheSupportProgramAsksForThePersonsOwnLetter(t *testing.T) {
	b, err := os.ReadFile("letter_support_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "NewNTUnicodeString(`\\??\\` + letter)") || strings.Contains(s, "windows.QueryDosDevice(") {
		t.Error("it asks for another name, or needs the whole list")
	}
	for _, f := range []string{"fs_windows.go", "act_windows.go"} {
		if b, err = os.ReadFile(f); err != nil || strings.Contains(string(b), "QueryDosDevice(") {
			t.Errorf("%s asks by itself: %v", f, err)
		}
	}
}

func reparseBuf(tag uint32, subst, print string, flags uint32, symlink bool) []byte {
	s16 := utf16.Encode([]rune(subst))
	p16 := utf16.Encode([]rune(print))
	pathAt := 16
	if symlink {
		pathAt = 20
	}
	b := make([]byte, pathAt+2*len(s16)+2*len(p16))
	binary.LittleEndian.PutUint32(b, tag)
	binary.LittleEndian.PutUint16(b[4:], uint16(len(b)-8))
	binary.LittleEndian.PutUint16(b[8:], 0)
	binary.LittleEndian.PutUint16(b[10:], uint16(2*len(s16)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*len(s16)))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*len(p16)))
	if symlink {
		binary.LittleEndian.PutUint32(b[16:], flags)
	}
	for i, c := range append(s16, p16...) {
		binary.LittleEndian.PutUint16(b[pathAt+2*i:], c)
	}
	return b
}

func TestParseReparse(t *testing.T) {
	tag, s, rel, ok := parseReparse(reparseBuf(reparseTagSymlink, `\??\UNC\10.100.0.1\share`, `\\10.100.0.1\share`, 0, true))
	if !ok || tag != reparseTagSymlink || s != `\??\UNC\10.100.0.1\share` || rel {
		t.Fatalf("symlink: %x %q %v %v", tag, s, rel, ok)
	}
	if _, s, rel, ok = parseReparse(reparseBuf(reparseTagSymlink, `..\x`, `..\x`, symlinkFlagRelative, true)); !ok || s != `..\x` || !rel {
		t.Fatalf("relative: %q %v %v", s, rel, ok)
	}
	if _, s, _, ok = parseReparse(reparseBuf(reparseTagMountPoint, `\??\C:\Data`, `C:\Data`, 0, false)); !ok || s != `\??\C:\Data` {
		t.Fatalf("junction: %q %v", s, ok)
	}
	good := reparseBuf(reparseTagSymlink, `\??\C:\x`, ``, 0, true)
	for i := 0; i < len(good); i++ { // every cut is refused, never read past
		if _, _, _, ok := parseReparse(good[:i]); ok {
			t.Fatalf("a buffer cut at %d was read", i)
		}
	}
	lie := append([]byte(nil), good...)
	binary.LittleEndian.PutUint16(lie[10:], 4000) // a name longer than the buffer
	if _, _, _, ok := parseReparse(lie); ok {
		t.Fatal("a substitute name past the buffer was read")
	}
	if _, _, _, ok := parseReparse(reparseBuf(0x80000023, `x`, ``, 0, false)); ok { // AF_UNIX: not ours to follow
		t.Fatal("another tag read as a link")
	}
}

// The targets that lead to another computer are refused WITHOUT
// opening them; the local ones become a path the walk judges again from its
// root (a drive letter then by QueryDosDevice: localDevice).
func TestLinkTargets(t *testing.T) {
	dir := `C:\Users\rtuser\Downloads`
	cases := []struct {
		subst string
		rel   bool
		want  string
		err   error
	}{
		{`\??\UNC\10.100.0.1\share`, false, "", ErrRemote},
		{`\??\unc\host\share\x`, false, "", ErrRemote},
		{`\Device\Mup\host\share`, false, "", ErrRemote},
		{`\??\GLOBALROOT\Device\Mup\host\share`, false, "", ErrRemote},
		{`\DosDevices\C:\x`, false, "", ErrRemote},
		{`\??\Global\Z:\x`, false, "", ErrRemote},
		{`\\host\share`, false, "", ErrRemote},
		{`\??\C:/x`, false, "", ErrRemote},
		{`\??\C:\Data\x`, false, `C:\Data\x`, nil},
		{`\??\c:`, false, `C:\`, nil},
		{`\??\Z:\x`, false, `Z:\x`, nil}, // a mapped drive: refused by the walk's localRoot
		{`\??\Volume{0a1b2c3d-1111-2222-3333-444455556666}\x`, false, `\\?\Volume{0a1b2c3d-1111-2222-3333-444455556666}\x`, nil},
		{`\??\Volume{0a1b2c3d-1111-2222-3333-44445555666}\x`, false, "", ErrRemote},
		{`..\Desktop`, true, `C:\Users\rtuser\Desktop`, nil},
		{`.\a\.\b`, true, `C:\Users\rtuser\Downloads\a\b`, nil},
		{`\Data`, true, `C:\Data`, nil},
		{`..\..\..\..\..`, true, "", ErrNotFound},
		{`a:b`, true, "", ErrNotFound},
	}
	for _, c := range cases {
		got, err := linkTarget(c.subst, c.rel, dir)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("linkTarget(%q, %v) = %q, %v; want %q, %v", c.subst, c.rel, got, err, c.want, c.err)
		}
	}
}

func TestSplitAndLocalDevice(t *testing.T) {
	for p, want := range map[string]string{
		`C:\Users\a`: `C:|0|Users,a`, `C:\`: `C:|0|`, `C:`: `C:|0|`, `C:\a\`: `C:|0|a`,
		`\\srv\home\docs`: `\\srv\home|2|docs`,
		`\\?\Volume{0a1b2c3d-1111-2222-3333-444455556666}\x`: `\\?\Volume{0a1b2c3d-1111-2222-3333-444455556666}|1|x`,
	} {
		root, kind, comps, err := splitWinPath(p)
		if got := root + "|" + string(rune('0'+kind)) + "|" + strings.Join(comps, ","); err != nil || got != want {
			t.Errorf("splitWinPath(%q) = %q, %v", p, got, err)
		}
	}
	for _, bad := range []string{`C:\a\..\b`, `C:\a\.\b`, `C:\a\\b`, `\\.\pipe\x`, `\\?\C:\x`, `a\b`, `C:\a:b`, `\\srv`} {
		if _, _, _, err := splitWinPath(bad); err == nil {
			t.Errorf("splitWinPath(%q) accepted", bad)
		}
	}
	for dev, want := range map[string]bool{
		`\Device\HarddiskVolume3`:                          true,
		`\Device\HarddiskDmVolumes\PC0Dg0\Volume1`:         true,
		`\Device\LanmanRedirector\;Z:0000000000012345\h\s`: false,
		`\Device\Mup\;WebDavRedirector\h`:                  false,
		`\??\C:\folder`:                                    false, // SUBST
		`\??\UNC\host\share`:                               false,
		`\Device\CdRom0`:                                   true,
		`\Device\CdRom12`:                                  true,
		`\Device\CdRom`:                                    false,
		`\Device\CdRom0\folder`:                            false,
		`\Device\CdRomRedirector\;D:0\h\s`:                 false,
		``:                                                 false,
	} {
		if localDevice(dev) != want {
			t.Errorf("localDevice(%q) != %v", dev, want)
		}
	}
	if mapErr(ErrRemote) != NetworkPath {
		t.Error("ErrRemote is not network_path")
	}
}

// remoteFS: a link in Downloads leads to a share. Like WinFS, its
// OpenDir refuses the path before anything reaches the share; it counts
// what would have been sent there.
type remoteFS struct {
	*MemFS
	contacted int
}

func (r *remoteFS) OpenDir(p string) (Dir, error) {
	if strings.Contains(strings.ToLower(p), `\net`) {
		return nil, ErrRemote
	}
	return r.MemFS.OpenDir(p)
}

// Through the helper: list, upload, download and the CLEAN all answer
// network_path at once (no 5 s wait, no helper killed).
func TestHelperRefusesAtOnce(t *testing.T) {
	rg := newRig(t)
	h := &helperState{fs: &remoteFS{MemFS: rg.fs}}
	f := KnownDownloads + `\net`
	t0 := time.Now()
	if r, _ := h.listing(f); r != NetworkPath {
		t.Errorf("list: %v", r)
	}
	if r := h.openUp(f, "x.bin", 10, 0, false); r != NetworkPath {
		t.Errorf("upload: %v", r)
	}
	if r := h.openDown(f, "x.bin", 10); r != NetworkPath {
		t.Errorf("download: %v", r)
	}
	if r, _ := h.do(HClean, appendStr(appendStr(nil, f), "x.bin")); r != NetworkPath {
		t.Errorf("clean: %v", r)
	}
	if d := time.Since(t0); d > time.Second {
		t.Errorf("took %v", d)
	}
}

// At the server's stand-in: an upload refused as network_path made no part,
// so it is never on the clean list (before: listed at every session start,
// and the helper went back to that folder each time); and a network_path
// answer to a clean confirms the part unreachable, so it is not listed again.
func TestCleanListLeavesNetworkPaths(t *testing.T) {
	gpub, gpriv, _ := ed25519Key()
	a := NewAuthority(gpriv)
	var sid, sid2, sid3 [16]byte
	sid[0], sid2[0], sid3[0] = 1, 2, 3
	rights := grant.View | grant.Input | grant.Files
	a.OpenSession(sid, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	start := func(folder, name string) uint64 {
		tk, id, why := a.Request(sid, "u1", Up, folder, name, 100, false)
		if why != "" {
			t.Fatal(why)
		}
		if _, _, err := a.Authorize(tk); err != nil {
			t.Fatal(err)
		}
		return id
	}
	net := start(KnownDownloads+`\net`, "a.bin")
	a.Done(net, NetworkPath, 0, [32]byte{})
	other := start(KnownDownloads+`\sub`, "b.bin")
	a.Done(other, Differs, 0, [32]byte{})
	a.OpenSession(sid2, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	c, err := ParseClean(gpub, a.CleanFor(sid2))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Parts) != 1 || c.Parts[0].Name != "b.bin" {
		t.Fatalf("clean list: %+v", c.Parts)
	}
	// the folder of b.bin became a link to a share since: the PC answers
	// network_path; the row is settled, not listed for ever
	a.Cleaned(sid2, []Result{NetworkPath})
	if !a.Row(other).Cleaned {
		t.Fatal("a network_path answer left the row on the list")
	}
	a.OpenSession(sid3, SessRow{Device: device, Link: 1, User: "u1", Team: "t1", Rights: rights})
	if c, _ := ParseClean(gpub, a.CleanFor(sid3)); len(c.Parts) != 0 {
		t.Fatalf("listed again: %+v", c.Parts)
	}
}

// emptyDrive: every folder is on a drive with nothing in it, as openByPath says it.
type emptyDrive struct{ *MemFS }

func (emptyDrive) OpenDir(string) (Dir, error)          { return nil, ErrNoMedium }
func (emptyDrive) OpenAct(string, bool) (ActDir, error) { return nil, ErrNoMedium }

// A drive that is not ready: to look and to download it is not_found. A rename, a delete and the clean of a
// part never say so, because their not_found is read as "it is gone".
func TestADriveThatIsNotReadyIsNoProofThatAnItemIsGone(t *testing.T) {
	fs := actFS(t)
	e := emptyDrive{fs}
	h := &helperState{fs: e}
	if r, _ := h.listing(KnownDocuments); r != NotFound {
		t.Errorf("list: %v", r)
	}
	if r := h.openDown(KnownDocuments, "draft.docx", 9); r != NotFound {
		t.Errorf("download: %v", r)
	}
	if r, _ := h.do(HClean, appendStr(appendStr(nil, KnownDocuments), "x.bin")); r != HelperFailed {
		t.Errorf("clean: %v", r)
	}
	for what, a := range map[string]Transfer{"bin": ask(fs, Delete, draft), "for good": permanent(ask(fs, Delete, draft)),
		"rename": renamed(ask(fs, Rename, draft), "other.docx")} {
		if r := Act(e, a, onC, time.Now()); r != HelperFailed && !(what == "for good" && r == Fields) { // the support program never deletes for good
			t.Errorf("%s: %v", what, r)
		}
	}
	// Only the open of a drive's root says it: inside a drive that dropped out, no name is taken for gone.
	s := winSrc(t)
	if strings.Contains(funcBody(t, s, "func werr("), "NOT_READY") || !strings.Contains(funcBody(t, s, "func openByPath("), "ERROR_NOT_READY") {
		t.Error("ERROR_NOT_READY is read in another place than openByPath")
	}
}
