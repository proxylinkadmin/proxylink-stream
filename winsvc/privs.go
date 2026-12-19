// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

// The worker's privileges.
//
// Earlier versions ran the worker with the service's own LocalSystem token,
// duplicated whole: SeDebug, SeTcb, SeImpersonate, SeBackup, SeRestore,
// SeTakeOwnership, SeAssignPrimaryToken, SeLoadDriver ... every privilege of
// SYSTEM, in the process that parses what the network sends.
//
// Now the service makes the worker's token with CreateRestrictedToken
// and DELETES every privilege but WorkerKeep (deleted, not disabled: a
// deleted privilege cannot be enabled again ON THIS TOKEN),
// reads the new token back and refuses to start a worker whose token holds
// anything else. The worker reads its own token at start, writes one line
// with it to worker.log, removes anything extra (a second lock) and ends
// when it cannot.
//
// What the worker does, and why none of it needs a privilege:
//
//   - Desktop Duplication (DXGI) and the GDI fallback: the thread is attached
//     to the input desktop (OpenInputDesktop, SetThreadDesktop); access is
//     decided by the desktop's DACL against the token's SIDs (SYSTEM, which
//     is KEPT: the SIDs are not restricted), never by a privilege. That is
//     also what lets it see the Winlogon (secure) desktop.
//   - Media Foundation, the hardware encoders (NVENC, QSV, AMF through MF)
//     and the VP8 software encoder: user-mode work on the GPU and CPU.
//   - The network: one outgoing TCP connection and one connected UDP socket
//     (no bind below 1024, no raw socket).
//   - Its files in the store (logs, the key, the config): the store's DACL
//     names SYSTEM.
//   - input (input builds): the injection call on the input desktop it attached
//     to. UIPI compares INTEGRITY levels; the token stays at System
//     integrity (CreateRestrictedToken keeps the integrity label), so input
//     still reaches elevated windows and the secure desktop. No privilege.
//   - What DOES need a privilege is not in the worker: Ctrl+Alt+Del
//     (the secure attention call) is sent by the service; WTSQueryUserToken (SeTcb) for the
//     notice and the clipboard helper is called by the service; the
//     session move of the token (SetTokenInformation TokenSessionId, SeTcb)
//     is done by the service on the token before the worker exists.
//
// SeChangeNotifyPrivilege stays: "bypass traverse checking". Every process
// on Windows has it (Users hold it too); CreateRestrictedToken with
// DISABLE_MAX_PRIVILEGE keeps it as well. Without it, opening a path checks
// traverse rights on every folder above it, which breaks loading DLLs and
// files under folders with narrow ACLs; it grants no access to any object.
//
// Not changed, on purpose: the token's SIDs (SYSTEM, Administrators as an
// owner group) and its integrity level. Making SYSTEM deny-only would cost
// the secure desktop and the store; lowering integrity would cost input to
// elevated windows.
//
// NOT A BOUNDARY. This removes privileges from
// THIS token only. Code running in the worker is still SYSTEM at System
// integrity and can open the service's process and token by DACL and take
// its privileges back: OpenProcess(PROCESS_ALL_ACCESS) on the service (the
// default DACL of a SYSTEM process grants SYSTEM full access; the job does
// not stop it), or OpenProcessToken + duplicate + impersonate (allowed
// without SeImpersonate for the same user at the same or lower integrity).
// It can also read and write whatever SYSTEM may by DACL. This is a speed
// bump against a confused deputy, not a boundary. The boundary is a
// different identity for the network parsers (the later slice: a separate
// identity or AppContainer; or, if the worker must stay SYSTEM, the
// service's process and token DACLs denying a SID only the worker carries,
// measured). Not measured yet.
var WorkerKeep = []string{"SeChangeNotifyPrivilege"}

// dropAllBut: every element of have that is not in keep, in have's order.
// Used with LUIDs on Windows; pure so it is tested here.
func dropAllBut[T comparable](have, keep []T) []T {
	k := make(map[T]bool, len(keep))
	for _, x := range keep {
		k[x] = true
	}
	var out []T
	for _, x := range have {
		if !k[x] {
			out = append(out, x)
		}
	}
	return out
}

// ExtraPrivileges: the names in have that WorkerKeep does not allow.
func ExtraPrivileges(have []string) []string { return dropAllBut(have, WorkerKeep) }
