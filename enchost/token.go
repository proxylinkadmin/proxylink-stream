// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import "fmt"

// TokenLevel is how far below the worker the encoder host runs (levels
// revised after a test on a PC with an NVIDIA GPU on
// 2026-12-18). Every level: every privilege removed but
// SeChangeNotifyPrivilege (CreateRestrictedToken DISABLE_MAX_PRIVILEGE) and
// integrity Low (S-1-16-4096), in a job of its own (it cannot start a
// process, and it ends with its worker). They differ in the SIDs:
//
//   - TokenLow ("low", level A, the default in earlier versions, now the
//     FALLBACK of the default: see TokenLowDesk): SYSTEM and
//     Administrators enabled. The only level that ran NVIDIA's encoder in the
//     child on a test PC with an NVIDIA GPU (24 children, mf-h264-hw).
//     What a compromised child at A CAN do:
//     read the device key files and anything else SYSTEM can read that
//     carries no NO_READ_UP label, the registry's LSA secrets included;
//     write objects labelled Low whose DACL grants SYSTEM, i.e. the user's
//     %USERPROFILE%\AppData\LocalLow, ...\Temp\Low and
//     HKCU\Software\AppData\LowRegistry, which the user's own Low processes
//     (browsers) and the user read; squat named objects in the session's
//     Low BaseNamedObjects (denial of service, not injection); and, "not shown
//     to be no", start any configured service or stop ours or others, pause
//     or continue one, and send one its own control codes (128-255, which
//     some third-party services act on), because SERVICE_START, SERVICE_STOP,
//     SERVICE_PAUSE_CONTINUE and SERVICE_USER_DEFINED_CONTROL are
//     GENERIC_EXECUTE for a service and mandatory integrity blocks only the
//     rights in a GENERIC_WRITE mapping (not measured yet). SERVICE_CHANGE_CONFIG
//     and SC_MANAGER_CREATE_SERVICE ARE in the GENERIC_WRITE mappings, so it
//     cannot create a service or change one's binary. What
//     it CANNOT do: start a
//     process itself (job ACTIVE_PROCESS = 1, no breakaway); open the worker
//     or the service process beyond SYNCHRONIZE / QUERY_LIMITED (process
//     objects are NO_READ_UP and NO_WRITE_UP, the worker is System
//     integrity); impersonate the worker through its pipe beyond
//     Identification (no SeImpersonate); write up to anything at
//     Medium or above; outlive its worker. It runs on the user's
//     desktop (winsta0\default), where UIPI, not the DACL, refuses its
//     messages, hooks and synthetic input to the user's (Medium) windows.
//     UIPI is one-way: at A the console user's own
//     processes (Medium) can send messages to any window of the child, and
//     their global hooks are loaded into any thread of it that creates a
//     window or reads messages. A DLL of theirs there runs with everything in
//     the "can" list above. Our code makes no window (COM is MTA); vendor
//     code is not measured. The worker, at System integrity, is not
//     reachable this way; low-desk closes it for the child.
//   - TokenLowDesk ("low-desk", THE DEFAULT):
//     A's token, unchanged, on the same private desktop as low-deny-desk
//     (DACL SYSTEM only). A's token has SYSTEM enabled, so it may open
//     winsta0 and its desktop by NAME as well as through the inherited
//     handles: it does not depend on which one Windows takes. The console
//     user cannot open, switch to or hook that desktop, and hooks and
//     messages stay inside one desktop, so the inbound channel described
//     under A is closed. On a test PC its probe PASSES with NVIDIA (step 3
//     WinSta0, step 4 plenc-...). Strictly narrower than A: same token, one channel
//     fewer. Its residual, exactly: every line of
//     A's "can" list above holds unchanged (the device key read was shown
//     ALLOWED at low-desk too, probe step 8); and because SYSTEM is enabled
//     the private desktop does not CONFINE the child: it can open
//     winsta0\default by name itself (its inherited handles are limited, its
//     token is not), and there mandatory integrity, not the DACL, decides:
//     the rights in the GENERIC_WRITE mappings of a window station and a
//     desktop (the clipboard, hooks, journal, switching) are refused to Low,
//     the read rights (enumerate, read objects, read the screen) are not, and
//     UIPI still refuses its messages and hooks to the user's Medium windows.
//     Whether a Low process there can read the screen's pixels is not
//     measured. What low-desk closes is the other direction only: nothing of
//     the user reaches INTO the child's desktop. When the private desktop
//     cannot be made, the DEFAULT (no enc_host_token) falls back to A for
//     that child, said in the worker's log and counted (DesktopFallbacks);
//     an explicit enc_host_token=low-desk does not fall back (a
//     measurement must see the failure).
//   - TokenLowDeny ("low-deny", level B): SYSTEM and Administrators
//     deny-only, so an ACL that grants only them (the device-key folder, the
//     user's profile, LowRegistry, the SCM and service DACLs) refuses the
//     child. FAILS on a test PC with an NVIDIA GPU: exit 0xC0000142 (STATUS_DLL_INIT_FAILED)
//     before main. The Go runtime loads winmm.dll before main, winmm loads
//     user32, and user32 connects the process to the window station and
//     desktop it inherited BY NAME (winsta0\default), opened with the child's
//     own token; no SID that their DACL grants is enabled in it. Kept for the
//     probe rows only.
//   - TokenLowDenyDesk ("low-deny-desk"): B's token, started on a PRIVATE
//     desktop of the worker's window station that the worker creates
//     (DACL: SYSTEM only, owner SYSTEM, label Low) and hands to the child as
//     two inherited HANDLES (a window station and a desktop handle with
//     limited rights) and by name in lpDesktop. The documented order is that
//     Windows connects a process to an inherited window station and desktop
//     handle before it tries a name; whether it does so while lpDesktop also
//     names the desktop is NOT shown, and B's token cannot
//     open the desktop by name. So a 0xC0000142 here is undecided, not "not
//     the desktop". Not the default until measurements on real PCs decide it.
//   - TokenLowWR ("low-wr", level A-wr): A plus WRITE_RESTRICTED with the
//     restricting SID RESTRICTED (S-1-5-12). Starts, but NVIDIA's transform
//     refuses it (HRESULT 0x8007045A on a test PC). Kept for the probe.
type TokenLevel int

const (
	TokenLow TokenLevel = iota
	TokenLowDeny
	TokenLowWR
	TokenLowDenyDesk
	TokenLowDesk
)

func (l TokenLevel) String() string {
	switch l {
	case TokenLowDeny:
		return "low-deny"
	case TokenLowWR:
		return "low-wr"
	case TokenLowDenyDesk:
		return "low-deny-desk"
	case TokenLowDesk:
		return "low-desk"
	}
	return "low"
}

// DenyOnly: SYSTEM and Administrators are deny-only in the child's token.
func (l TokenLevel) DenyOnly() bool { return l == TokenLowDeny || l == TokenLowDenyDesk }

// PrivateDesktop: the child runs on a desktop of its own, handed over as
// inherited handles and named in lpDesktop (low-deny-desk, low-desk).
func (l TokenLevel) PrivateDesktop() bool { return l == TokenLowDenyDesk || l == TokenLowDesk }

// Launch is how the encoder host is started: its token level, and whether
// it gets no console at all (DETACHED_PROCESS) instead of a console without
// a window (CREATE_NO_WINDOW, the default). Detached is the probe's second
// variable: it tells kernelbase's console initialisation apart from
// user32's window station and desktop as the cause of 0xC0000142.
type Launch struct {
	Level    TokenLevel
	Detached bool
	// FallbackLow: the default's rule. At low-desk, when the
	// private desktop cannot be made, this child starts at low (A) on the
	// user's desktop instead of not starting.
	FallbackLow bool
	// HandlesOnly (a probe variable): the
	// private desktop is NOT named in lpDesktop (an empty string), so
	// Windows can connect the child only through the inherited handles. At
	// low-deny-desk this tells "Windows took the name" apart from "the
	// handles are not enough".
	HandlesOnly bool
}

func (l Launch) String() string {
	s := l.Level.String()
	if l.HandlesOnly {
		s += "+handles"
	}
	if l.Detached {
		s += "+detached"
	}
	if l.FallbackLow && l.Level.PrivateDesktop() {
		s += " (low if the private desktop cannot be made)"
	}
	return s
}

// ParseConsole reads the worker option enc_host_console: "" or "nowindow"
// (the default) or "detached".
func ParseConsole(s string) (bool, error) {
	switch s {
	case "", "nowindow":
		return false, nil
	case "detached":
		return true, nil
	}
	return false, fmt.Errorf("enc_host_console %q: nowindow or detached", s)
}

// DefaultTokenLevel is what an empty enc_host_token gives. ONE constant:
// low-desk (A's token on our private desktop; its probe passed
// with NVIDIA on a test PC), with A as the fallback when
// the private desktop cannot be made (DefaultLaunch). A was the default
// before; B never started on that test PC.
const DefaultTokenLevel = TokenLowDesk

// DefaultLaunch is the worker's launch for its options: enc_host_token
// (token), enc_host_console (detached). Only the DEFAULT (an empty token
// word) falls back to A when the private desktop cannot be made.
func DefaultLaunch(token string, detached bool) (Launch, error) {
	l, err := ParseTokenLevel(token)
	if err != nil {
		return Launch{}, err
	}
	return Launch{Level: l, Detached: detached, FallbackLow: token == ""}, nil
}

// AllTokenLevels: every level.
var AllTokenLevels = []TokenLevel{TokenLow, TokenLowDesk, TokenLowWR, TokenLowDeny, TokenLowDenyDesk}

// AllProbes is what enc_host_probe=all runs, in this order: the five levels
// as the worker starts them (low-desk right after low), then B and B-desk
// with no console. The pairs isolate one variable each: low vs low-desk and
// low-deny vs low-deny-desk (only the desktop differs), low-deny vs
// low-deny+detached (only the console differs).
//
// And last, low-deny-desk with no console and the desktop NOT named
// (+handles): the one variable left between "Windows took the name" and "the
// inherited handles are not enough".
var AllProbes = []Launch{{Level: TokenLow}, {Level: TokenLowDesk}, {Level: TokenLowWR}, {Level: TokenLowDeny}, {Level: TokenLowDeny, Detached: true},
	{Level: TokenLowDenyDesk}, {Level: TokenLowDenyDesk, Detached: true}, {Level: TokenLowDenyDesk, Detached: true, HandlesOnly: true}}

// ParseTokenLevel reads the worker option enc_host_token. "" is the default
// (DefaultTokenLevel). There is deliberately no word for the worker's own
// token.
func ParseTokenLevel(s string) (TokenLevel, error) {
	switch s {
	case "":
		return DefaultTokenLevel, nil
	case "low-deny":
		return TokenLowDeny, nil
	case "low-deny-desk":
		return TokenLowDenyDesk, nil
	case "low-desk":
		return TokenLowDesk, nil
	case "low-wr":
		return TokenLowWR, nil
	case "low":
		return TokenLow, nil
	}
	return DefaultTokenLevel, fmt.Errorf("enc_host_token %q: low, low-desk, low-deny-desk, low-deny or low-wr", s)
}

// DLLMode is the child's own loader rule, passed to it as
// -dll=strict|policy.
//
//   - "strict" (default): SetDefaultDllDirectories(SYSTEM32 | APPLICATION_DIR)
//     AND the image load policy (no remote images, no images labelled Low,
//     System32 first).
//   - "policy": the image load policy only, for the case a measurement shows
//     NVIDIA's transform cannot find its DriverStore siblings under strict.
func ParseDLLMode(s string) (string, error) {
	switch s {
	case "", "strict":
		return "strict", nil
	case "policy":
		return "policy", nil
	}
	return "", fmt.Errorf("dll mode %q: strict or policy", s)
}
