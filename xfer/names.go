// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// The name and folder rules. ONE copy in this repo: the server's request door
// (the Authority stand-in), the service before it asks the helper, and the
// helper before it opens anything all call these. The ProxyLink server carries
// its own copy whose cases are held equal by a shared fixture
// (testdata/names.json).
//
// Refused, never "fixed":
//   - empty, over 255 UTF-16 units, "." and "..";
//   - < > : " / \ | ? * anywhere (so no alternate data stream: no ":" at all);
//   - every character that is not graphic: Unicode Cc, Cf (U+202E RIGHT-TO-LEFT
//     OVERRIDE, U+200E/F, U+2066-2069, zero width joiners), Co, Cn, Cs, Zl, Zp.
//     That is ProjectName::clean's class list (Cc, Cf, Co, Cn, Zl, Zp), so a
//     PC-written name that reads like a PDF and is an .exe never reaches the
//     audit log, the panel or the connector;
//   - a trailing dot or space (Windows drops them, so the name written would
//     not be the name signed);
//   - Windows' reserved device names, with or without an extension, also with
//     trailing spaces before the dot (CON, PRN, AUX, NUL, COM0-9, LPT0-9, the
//     superscript COM/LPT digits, CONIN$, CONOUT$);
//   - our own part suffix ".proxylink-part" (a technician cannot make or
//     overwrite a file that looks like an unfinished transfer).
//
// A folder is either a known folder word (KnownDownloads ...), optionally
// followed by folders below it ("known:downloads\a\b"), or an absolute
// local path "X:\a\b" (uploads: known folders only, CheckUploadFolder): a drive letter, ":" ONLY at index 1, backslashes only,
// every component a valid name. Refused: UNC (\\host\share), device paths
// (\\?\, \\.\), drive-relative "C:foo", forward slashes, "." and ".."
// components, a trailing backslash except on the root, over MaxFolderBytes.
// Mapped network drives and junctions cannot be seen in a string: the HELPER
// refuses them on the path it resolved from the opened handle (helper.go).

const (
	MaxNameUnits   = 255
	MaxFolderBytes = 1024
	PartSuffix     = ".proxylink-part"

	KnownDownloads = "known:downloads"
	KnownDesktop   = "known:desktop"
	KnownDocuments = "known:documents"

	// The helper's own words for folders no upload may land in, whatever
	// known folder a path is reached through (never a folder word the page or
	// the ProxyLink server may send: IsKnownFolder does not take them).
	knownProfile      = "profile:home"
	knownRoamingData  = "profile:appdata-roaming"
	knownLocalData    = "profile:appdata-local"
	knownLocalLowData = "profile:appdata-locallow"
)

// Why a name or folder was refused: closed words, shown to the technician
// with the rule they name (never the input echoed into a log).
const (
	RefEmpty     = "name_empty"
	RefLong      = "name_too_long"
	RefChar      = "name_forbidden_character"
	RefInvisible = "name_invisible_or_direction_mark"
	RefTrailing  = "name_trailing_dot_or_space"
	RefReserved  = "name_reserved_by_windows"
	RefPart      = "name_is_a_part_file"
	RefDots      = "name_dots"
	RefUTF8      = "not_utf8"
	RefFolder    = "folder_not_a_local_path"
	RefFolderLen = "folder_too_long"
	RefNetwork   = "folder_network_path"
	// An upload goes only into Downloads, Desktop or Documents (and
	// folders below them), never into Documents\WindowsPowerShell or
	// Documents\PowerShell (profiles and modules run code).
	RefUploadPlace      = "upload_only_to_downloads_desktop_documents"
	RefUploadPowerShell = "upload_powershell_folder"
	// A file Explorer reads on
	// display (it can make the PC authenticate to another host).
	RefExplorerFile = "name_explorer_reads_this_file"
)

// ExplorerFilesAllowed is a product switch: off
// (the default, the stricter answer) = an upload named
// *.url, *.lnk, *.scf, *.library-ms, *.searchConnector-ms or desktop.ini is
// refused by NAME at every gate (the authorise stand-in, the worker, the
// service, the helper). Explorer reads these when the folder is shown, and an
// icon or target of \\host\x makes the PC authenticate to that host; the
// Desktop is always shown.
var ExplorerFilesAllowed = false

// They include the four theme and web-shortcut names.
var explorerExts = []string{".URL", ".LNK", ".SCF", ".LIBRARY-MS", ".SEARCHCONNECTOR-MS",
	".THEME", ".THEMEPACK", ".DESKTOPTHEMEPACK", ".WEBSITE"}

// loadedExts: "a file another program loads by
// name without the user choosing it". An installer the user starts in
// Downloads loads a DLL beside it; an .exe reads its .config, .manifest and
// .local; a DirectShow filter (.ax), a codec (.acm), an input method (.ime),
// a telephony provider (.tsp) and a resource library (.rll) are LoadLibrary
// targets too. Refused for an UPLOAD whatever the customer's Explorer switch says.
// While Classic Files (UltraVNC writes anywhere, any name) sits beside this,
// the rule protects against a mistake and a compromised page, edge or ingest,
// not against the technician; it is the boundary on a PC with no UltraVNC.
var loadedExts = []string{".DLL", ".OCX", ".CPL", ".DRV", ".SYS", ".MUI", ".AX", ".ACM", ".IME", ".TSP", ".RLL", ".LOCAL", ".MANIFEST", ".CONFIG"}

// short3: the refused THREE-letter extensions. Windows gives "x.dllx" the
// 8.3 alias X~1.DLL, which a "*.dll" enumeration finds, so an extension that
// BEGINS with one of these is refused like the extension itself.
var short3Explorer = []string{"URL", "LNK", "SCF"}
var short3Loaded = []string{"DLL", "OCX", "CPL", "DRV", "SYS", "MUI", "ACM", "IME", "TSP", "RLL"}

// RefLoadedFile: the name is of that class.
const RefLoadedFile = "name_loaded_by_other_programs"

// RefShellFolder: a folder name that ends in ".{GUID}"
// (".{645FF040-5081-101B-9F08-00AA002F954E}": Explorer shows such a folder as
// the shell object that GUID names, the Recycle Bin for that one), the
// folder-shaped twin of the Explorer-file rule.
const RefShellFolder = "folder_name_is_a_shell_object"

// The path lengths the PC refuses past, counted in UTF-16
// units on the RESOLVED final path ("C:\Users\..."), whatever
// LongPathsEnabled says: Explorer neither opens nor easily deletes a file
// past MAX_PATH, and a folder past 247 cannot be entered there. The page
// cannot know the profile's length; the PC decides.
const (
	MaxFolderPathUnits = 247
	MaxFilePathUnits   = 259
)

// CheckFolderName: the name of a folder the PC is
// asked to MAKE. CheckUploadName (so a folder named desktop.ini, x.lnk or
// setup.exe.local, DotLocal DLL redirection beside setup.exe, is refused like
// the file it looks like), plus the ".{GUID}" shell-object rule. The
// PowerShell folder names below Documents are refused by CheckUploadFolder on
// the joined path (the words) and by the helper on the RESOLVED parent.
// A file's folder segments keep CheckName: an existing folder
// the user made is still a target for a single file.
func CheckFolderName(n string) string {
	if r := CheckUploadName(n); r != "" {
		return r
	}
	if endsInGUID(n) {
		return RefShellFolder
	}
	return ""
}

// endsInGUID: n ends in "." + "{" + 8-4-4-4-12 hex digits (either case) + "}".
func endsInGUID(n string) bool {
	const g = len("{00000000-0000-0000-0000-000000000000}")
	if len(n) < g+1 || n[len(n)-g-1] != '.' {
		return false
	}
	s := n[len(n)-g:]
	if s[0] != '{' || s[g-1] != '}' {
		return false
	}
	for i := 1; i < g-1; i++ {
		c := s[i]
		dash := i == 9 || i == 14 || i == 19 || i == 24
		if dash {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// sameName: two names Windows takes as one, compared as isPartName compares
// (each character upper-cased by itself). The folder opened
// after a collision must be the folder NAMED, never another one whose 8.3
// alias is that name.
func sameName(a, b string) bool { return strings.ToUpper(a) == strings.ToUpper(b) }

// FilesAllowed: the files right as every gate in this package reads it
// (grant.Rights.FilesUsable: files AND input unless grant.FilesWithoutInput).
func FilesAllowed(r grant.Rights) bool { return r.FilesUsable() }

// CheckUploadName: CheckName, plus the Explorer-file rule and the
// loaded-by-name class for an UPLOAD. Case per character, as isPartName.
func CheckUploadName(n string) string {
	if r := CheckName(n); r != "" {
		return r
	}
	u := strings.ToUpper(n)
	if !ExplorerFilesAllowed && explorerFile(u) {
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

// isPartName: the name ends in our part suffix. Case is compared as the
// three copies of this rule compare it (Go, the page, the server; the shared
// fixture holds them equal): each character upper-cased by itself, as Windows
// compares names (never a full mapping like "ß" to "SS").
func isPartName(n string) bool {
	return strings.HasSuffix(strings.ToUpper(n), strings.ToUpper(PartSuffix))
}

// knownRoot splits "known:downloads\a\b" into the known word and "a\b".
func knownRoot(f string) (word, sub string, ok bool) {
	word, sub, _ = strings.Cut(f, `\`)
	return word, sub, IsKnownFolder(word)
}

// CheckUploadFolder: where an UPLOAD may go, judged on the words
// (the authorise step's copy; the helper judges the RESOLVED path again):
// a known folder word, optionally with folders below it, never an absolute
// path, never Documents\WindowsPowerShell or Documents\PowerShell.
func CheckUploadFolder(f string) string {
	if r := CheckFolder(f); r != "" {
		return r
	}
	word, sub, ok := knownRoot(f)
	if !ok {
		return RefUploadPlace
	}
	if word == KnownDocuments && sub != "" {
		first, _, _ := strings.Cut(sub, `\`)
		if powerShellDir(first) {
			return RefUploadPowerShell
		}
	}
	return ""
}

// powerShellDir: a folder name PowerShell loads profiles and modules from,
// below Documents.
func powerShellDir(n string) bool {
	return strings.EqualFold(n, "WindowsPowerShell") || strings.EqualFold(n, "PowerShell")
}

func IsKnownFolder(f string) bool {
	return f == KnownDownloads || f == KnownDesktop || f == KnownDocuments
}

// UnderKnown: a known folder word, with or without folders below it.
func UnderKnown(f string) bool { _, _, ok := knownRoot(f); return ok }

// CheckName: "" when the name may be written, else the rule it breaks.
func CheckName(n string) string {
	if n == "" {
		return RefEmpty
	}
	if !utf8.ValidString(n) {
		return RefUTF8
	}
	if len(utf16.Encode([]rune(n))) > MaxNameUnits {
		return RefLong
	}
	if n == "." || n == ".." {
		return RefDots
	}
	for _, r := range n {
		if strings.ContainsRune(`<>:"/\|?*`, r) {
			return RefChar
		}
		if !unicode.IsGraphic(r) || r == utf8.RuneError {
			return RefInvisible
		}
	}
	if last := n[len(n)-1]; last == '.' || last == ' ' {
		return RefTrailing
	}
	if reserved(n) {
		return RefReserved
	}
	if isPartName(n) {
		return RefPart
	}
	return ""
}

func reserved(n string) bool {
	base := n
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) >= 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		d := base[3:]
		if len(d) == 1 && d[0] >= '0' && d[0] <= '9' {
			return true
		}
		switch d {
		case "¹", "²", "³":
			return true
		}
	}
	return false
}

// CheckFolder: "" when the folder may be used, else the rule it breaks.
func CheckFolder(f string) string {
	if IsKnownFolder(f) {
		return ""
	}
	if len(f) > MaxFolderBytes {
		return RefFolderLen
	}
	if !utf8.ValidString(f) {
		return RefUTF8
	}
	if strings.HasPrefix(f, "known:") {
		_, sub, ok := knownRoot(f)
		if !ok || sub == "" {
			return RefFolder
		}
		for _, c := range strings.Split(sub, `\`) {
			if r := CheckName(c); r != "" {
				return r
			}
		}
		return ""
	}
	if strings.HasPrefix(f, `\\`) || strings.HasPrefix(f, `//`) {
		return RefNetwork
	}
	if len(f) < 3 || !isDriveLetter(f[0]) || f[1] != ':' || f[2] != '\\' {
		return RefFolder // drive-relative "C:foo", relative, or no drive at all
	}
	if strings.ContainsRune(f, '/') || strings.IndexByte(f[2:], ':') >= 0 {
		return RefFolder
	}
	if f == f[:3] {
		return "" // the root of a drive
	}
	if strings.HasSuffix(f, `\`) {
		return RefFolder
	}
	for _, c := range strings.Split(f[3:], `\`) {
		if r := CheckName(c); r != "" {
			return r
		}
	}
	return ""
}

func isDriveLetter(b byte) bool { return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }

// FolderWord: what the audit log says of a folder (ONE rule,
// the server copy's too, held by the shared fixture): a WORD, never a path and
// never the folder's last part (it can be a person's name). The full path,
// which holds a Windows user name, lives on the transfer row only.
func FolderWord(f string) string {
	w, sub, ok := knownRoot(f)
	if !ok {
		return "another folder"
	}
	word := map[string]string{KnownDownloads: "Downloads", KnownDesktop: "Desktop", KnownDocuments: "Documents"}[w]
	if sub != "" {
		return "a folder in " + word
	}
	return word
}
