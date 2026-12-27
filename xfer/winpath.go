// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

// A symbolic link under an allowed
// folder that pointed to \\host\share made the PC send SMB to that host
// (and the user's NTLM to one that answers) BEFORE any refusal, and the clean
// list repeated it at every session start. The fix: the helper never lets
// the KERNEL follow a link. WinFS.OpenDir walks the path one component at a
// time, each opened relative to its parent with FILE_OPEN_REPARSE_POINT (the
// link itself, never its target), reads a name-surrogate reparse point's
// target with FSCTL_GET_REPARSE_POINT (data on the local volume: nothing is
// sent anywhere), and refuses a target that is not provably a local volume
// BEFORE anything opens it. A local target is walked the same way from its
// own root, so a chain of links is judged link by link. The pure parts are
// here (Linux tests run them); the calls are in fs_windows.go.

// ErrRemote: the path leads to another computer (a share, a mapped drive,
// a link whose target is one). Nothing was opened there. Result NetworkPath.
var ErrRemote = errors.New("a path to another computer")

const (
	reparseTagMountPoint = 0xA0000003 // IO_REPARSE_TAG_MOUNT_POINT (a junction)
	reparseTagSymlink    = 0xA000000C // IO_REPARSE_TAG_SYMLINK
	reparseNameSurrogate = 0x20000000 // IsReparseTagNameSurrogate: the point names ANOTHER object
	symlinkFlagRelative  = 1          // SYMLINK_FLAG_RELATIVE
	maxLinkHops          = 31         // links followed in one walk, then refused
)

func isNameSurrogate(tag uint32) bool { return tag&reparseNameSurrogate != 0 }

// isCloudTag: a tag of the cloud-files family
// (IO_REPARSE_TAG_CLOUD 0x9000001A and CLOUD_1..CLOUD_F, 0x9000101A ..
// 0x9000F01A: the provider number sits in bits 12-15), which OneDrive and
// every other sync engine on the Cloud Files API set on what it syncs,
// pinned or online-only alike. Never a name surrogate.
func isCloudTag(tag uint32) bool { return tag&0xFFFF0FFF == 0x9000001A }

// phcmRefused: what
// RtlSetThreadPlaceholderCompatibilityMode returned is a refusal, not the
// thread's previous mode. The call returns a CHAR in AL: the previous mode
// (0 application default, 1 disguise, 2 expose), or a negative value
// (PHCM_ERROR_INVALID_PARAMETER -1, PHCM_ERROR_NO_TEB -2). Only the low byte
// counts, whatever the rest of the register holds.
func phcmRefused(ret uintptr) bool { return int8(ret) < 0 }

// parseReparse: the substitute name of a junction or symbolic link from the
// REPARSE_DATA_BUFFER that FSCTL_GET_REPARSE_POINT returned. Any other tag:
// ok false. Every offset is checked against the buffer.
func parseReparse(b []byte) (tag uint32, subst string, relative, ok bool) {
	if len(b) < 8 {
		return 0, "", false, false
	}
	tag = binary.LittleEndian.Uint32(b)
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if 8+n > len(b) {
		return tag, "", false, false
	}
	b = b[:8+n]
	var pathAt int
	switch tag {
	case reparseTagMountPoint:
		pathAt = 16
	case reparseTagSymlink:
		pathAt = 20
	default:
		return tag, "", false, false
	}
	if len(b) < pathAt {
		return tag, "", false, false
	}
	so, sl := int(binary.LittleEndian.Uint16(b[8:])), int(binary.LittleEndian.Uint16(b[10:]))
	if sl == 0 || sl%2 != 0 || so%2 != 0 || pathAt+so+sl > len(b) {
		return tag, "", false, false
	}
	if tag == reparseTagSymlink {
		relative = binary.LittleEndian.Uint32(b[16:])&symlinkFlagRelative != 0
	}
	u := make([]uint16, sl/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[pathAt+so+2*i:])
	}
	return tag, string(utf16.Decode(u)), relative, true
}

// linkTarget: where a link found in the folder linkDir (a path walkPath
// accepts) leads, as a path walkPath accepts, or ErrRemote. Absolute targets
// only in the two forms that name a LOCAL volume: "\??\X:\..." (the drive
// letter is then checked by the walk: a mapped drive is refused there) and
// "\??\Volume{GUID}\...". Everything else ("\??\UNC\host\share", "\Device\
// Mup\...", "\??\GLOBALROOT\...", a DosDevices form) is refused: the PC
// cannot prove it local without opening it. A relative symbolic link is
// resolved lexically against linkDir, as Windows does, never above the root.
func linkTarget(subst string, relative bool, linkDir string) (string, error) {
	if strings.ContainsAny(subst, "/\x00") {
		return "", ErrRemote
	}
	if relative {
		root, _, comps, err := splitWinPath(linkDir)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(subst, `\`) {
			comps = nil // rooted: from the root of the link's own volume
		}
		for _, c := range strings.Split(subst, `\`) {
			switch c {
			case "", ".":
			case "..":
				if len(comps) == 0 {
					return "", ErrNotFound
				}
				comps = comps[:len(comps)-1]
			default:
				if strings.ContainsRune(c, ':') {
					return "", ErrNotFound
				}
				comps = append(comps, c)
			}
		}
		return joinWinPath(root, comps), nil
	}
	rest, ok := strings.CutPrefix(subst, `\??\`)
	if !ok {
		return "", ErrRemote
	}
	if len(rest) >= 2 && isDriveLetter(rest[0]) && rest[1] == ':' && (len(rest) == 2 || rest[2] == '\\') {
		return cleanAbs(strings.ToUpper(rest[:1]) + rest[1:2] + `\` + strings.TrimPrefix(rest[2:], `\`))
	}
	if g, ok := volumeGUID(rest); ok {
		return cleanAbs(`\\?\` + g + `\` + strings.TrimPrefix(rest[len(g):], `\`))
	}
	return "", ErrRemote
}

// volumeGUID: "Volume{8-4-4-4-12}" at the start of s, followed by the end
// or a backslash.
func volumeGUID(s string) (string, bool) {
	const n = len("Volume{00000000-0000-0000-0000-000000000000}")
	if len(s) < n || !strings.EqualFold(s[:7], "Volume{") || s[n-1] != '}' || (len(s) > n && s[n] != '\\') {
		return "", false
	}
	for i, c := range s[7 : n-1] {
		dash := i == 8 || i == 13 || i == 18 || i == 23
		if dash != (c == '-') || !dash && !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return "", false
		}
	}
	return s[:n], true
}

const (
	rootDrive  = iota // "X:"
	rootVolume        // "\\?\Volume{...}"
	rootUNC           // "\\server\share"
)

// splitWinPath: an absolute path as KnownFolderPath, a typed folder or
// linkTarget gives it: its root and its components. ".", ".." and empty
// components (but one trailing backslash) are refused: nothing here walks
// upwards by a name.
func splitWinPath(p string) (root string, kind int, comps []string, err error) {
	var rest string
	switch {
	case len(p) >= 3 && isDriveLetter(p[0]) && p[1] == ':' && p[2] == '\\':
		root, kind, rest = p[:2], rootDrive, p[3:]
	case len(p) == 2 && isDriveLetter(p[0]) && p[1] == ':':
		root, kind = p, rootDrive
	case strings.HasPrefix(p, `\\?\`):
		g, ok := volumeGUID(p[4:])
		if !ok {
			return "", 0, nil, ErrNotFound
		}
		root, kind, rest = p[:4+len(g)], rootVolume, strings.TrimPrefix(p[4+len(g):], `\`)
	case strings.HasPrefix(p, `\\`) && !strings.HasPrefix(p, `\\.\`):
		parts := strings.SplitN(p[2:], `\`, 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", 0, nil, ErrRemote
		}
		root, kind = `\\`+parts[0]+`\`+parts[1], rootUNC
		if len(parts) == 3 {
			rest = parts[2]
		}
	default:
		return "", 0, nil, ErrNotFound
	}
	rest = strings.TrimSuffix(rest, `\`)
	if rest == "" {
		return root, kind, nil, nil
	}
	for _, c := range strings.Split(rest, `\`) {
		if c == "" || c == "." || c == ".." || strings.ContainsAny(c, ":/") {
			return "", 0, nil, ErrNotFound
		}
		comps = append(comps, c)
	}
	return root, kind, comps, nil
}

func joinWinPath(root string, comps []string) string {
	return root + `\` + strings.Join(comps, `\`)
}

func cleanAbs(p string) (string, error) {
	root, _, comps, err := splitWinPath(strings.TrimSuffix(p, `\`))
	if err != nil {
		return "", err
	}
	return joinWinPath(root, comps), nil
}

// localDevice: target is what a drive letter stands for (deviceOf). Only a local
// volume's device or an optical drive's passes (what lies on a disc is read like any other
// disk; nothing can be written there, and our rules allow changes in the known folders only);
// a mapped drive (LanmanRedirector, Mup, a WebDAV
// or third-party redirector), a SUBST to anything and every device we do
// not know are not local (refused unless they are the user's own Folder
// Redirection, which the walk opens as before).
func localDevice(target string) bool {
	if n, ok := strings.CutPrefix(target, `\Device\CdRom`); ok {
		return n != "" && strings.Trim(n, "0123456789") == ""
	}
	return strings.HasPrefix(target, `\Device\HarddiskVolume`) || strings.HasPrefix(target, `\Device\HarddiskDmVolumes\`)
}

// createErr: Controlled Folder Access
// refuses a create by an app it does not allow with "not found"
// (ERROR_FILE_NOT_FOUND, measured: CreateFile and NtCreateFile alike), not
// "access denied". A FILE_CREATE of ONE checked name relative to a folder we
// hold open cannot be "not found" otherwise, so it is said as denied (the
// word whose sentence names Controlled folder access as a possibility, and
// that the batch counts).
//
// NOT measured: a parent that
// Explorer deleted with POSIX delete semantics (1903+ NTFS) while we hold
// it. If NTFS answers a create in it as not found, this says denied there
// too; on the batch's target both words stop, so nothing else changes.
func createErr(err error) error {
	if errors.Is(err, ErrNotFound) {
		return ErrDenied
	}
	return err
}
