// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

// What the support program does otherwise than a managed PC (rules_managed.go is the
// other half; no program holds both, and nothing sent to it can change which it has).
// The service and the helper, or the process of an action, each look for themselves:
//
//   - no resume, no clean list, no delete for good: the word is fields. An upload
//     that did not end is deleted, by the ends of ends_support.go;
//   - nothing for SYSTEM and the service accounts, whatever token the helper was given;
//   - with the full rights of an administrator, no change through a link (fullrights.go);
//   - the folders with ProxyLink's own keys, WireGuard's and UltraVNC's password stay shut, for a
//     look and for a change: denied (ours, holdsOurs). The PC may be managed by another team.
//
// Which names and places take a change is ONE table for both programs: rules_wide.go. Before it this program changed three folders only, took no .dll and no
// shortcut, and opened no other person's folder. A tool that was made then has its own
// program with it; the server signs the wide table only for a version on its list.
const supportRules = true

// refusedHere: what this program never does, whoever signed it.
func refusedHere(t Transfer) Result {
	if t.Dir == Up && (t.Offset != 0 || t.ResumeOf != 0) || t.Dir == Delete && t.Flags&FlagPermanent != 0 {
		return Fields
	}
	return OK
}

// whoFS: a platform that can say whom this process works as. One that cannot gives no files.
type whoFS interface{ OwnSID() (string, error) }

// aPerson: this process works as somebody, and not as Windows itself.
func (h *helperState) aPerson() Result {
	fs, ok := h.fs.(whoFS)
	if !ok {
		return HelperFailed
	}
	if sid, err := fs.OwnSID(); err != nil || sid == "" || serviceSIDs[sid] {
		return HelperFailed
	}
	return OK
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

// oursFS: the folders with the secrets of ProxyLink, of WireGuard and of UltraVNC on that PC. The person's plain rights never
// opened them, the full ones do.
type oursFS interface{ Ours() []string }

func (h *helperState) ourFolders() []string {
	if fs, ok := h.fs.(oursFS); ok {
		return fs.Ours()
	}
	return nil
}

// ours: the resolved folder fp is one of them or in one.
func (h *helperState) ours(fp string) Result {
	for _, o := range h.ourFolders() {
		if under(fp, o) {
			return Denied
		}
	}
	return OK
}

// holdsOurs: the folder p is one of them, is in one or has one in it.
func (h *helperState) holdsOurs(p string) Result {
	for _, o := range h.ourFolders() {
		if under(o, p) {
			return Denied
		}
	}
	return h.ours(p)
}
