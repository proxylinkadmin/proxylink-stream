// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

// Result: what the PC did with one message. Sent back per message on 'i'
// (moves are counted, not acknowledged one by one), so ingest's key log
// records what the PC APPLIED, not what the browser asked.
type Result byte

const (
	Applied        Result = 1
	NoRight        Result = 2  // the grant does not name the right
	BadMAC         Result = 3  // not made with the session's input key
	Replay         Result = 4  // sequence number not newer
	RateCapped     Result = 5  // over the cap of its kind
	BadCode        Result = 6  // a scan code not on the list
	SecureDesktop  Result = 7  // the input desktop is not the user's (lock, sign-in, UAC)
	StaleGen       Result = 8  // aimed at a picture that is not the current one
	Expired        Result = 9  // the grant's time ran out unrenewed
	Stopped        Result = 10 // the session is ending
	InjectFailed   Result = 11 // Windows inserted fewer events than given
	OutOfPicture   Result = 12
	BadBody        Result = 13
	SASPolicy      Result = 14 // the PC's policy does not let services send Ctrl+Alt+Del (counted)
	SASFailed      Result = 15
	ClipFailed     Result = 16
	NoUser         Result = 17 // nobody is signed in: no clipboard to use
	NotInThisBuild Result = 18 // the view-only build has no input code
	Busy           Result = 19 // a clipboard request is already running
	NotDPIAware    Result = 20 // the worker could not become per-monitor DPI aware: no input
	RightsChanged  Result = 21 // a renew named other rights: the session ended (grant.RenewKeeps)
	NoOutput       Result = 22 // no such screen now, or it cannot be shown (KindOutput)
	// ScreenMoved: a move, press or wheel that names the CURRENT generation and was not mapped,
	// because the picture's screen is not settled: another screen was asked for and its first
	// picture has not come, or Windows' monitor count or virtual screen is not what the capture
	// counted when it said which screen the picture is of. Not StaleGen: the page holds the right
	// generation and must not be told it is old.
	ScreenMoved Result = 23
	// ClipTooLong: the text on the PC's clipboard is longer than MaxClipUnits, so nothing was copied. A
	// managed PC says it since 0.1.5 (ClipFailed before): the page asks for the long text then (xfer/copied.go).
	ClipTooLong Result = 24
	// ClipGone: the PC does not have that paste (any more): it was put on the clipboard and something else was
	// copied since, its files were moved, its helper ended. The page sends it again (KindClipFiles).
	ClipGone Result = 25
)

var resultWords = map[Result]string{
	Applied: "applied", NoRight: "no_right", BadMAC: "bad_mac", Replay: "replay", RateCapped: "rate_capped",
	BadCode: "bad_code", SecureDesktop: "secure_desktop", StaleGen: "stale_generation", Expired: "grant_expired",
	Stopped: "stopped", InjectFailed: "inject_failed", OutOfPicture: "out_of_picture", BadBody: "bad_body",
	SASPolicy: "sas_refused_by_policy", SASFailed: "sas_failed", ClipFailed: "clipboard_failed", NoUser: "nobody_signed_in",
	NotInThisBuild: "not_in_this_build", Busy: "busy", NotDPIAware: "not_dpi_aware", RightsChanged: "rights_changed",
	NoOutput: "no_such_screen", ScreenMoved: "screens_changing", ClipTooLong: "clipboard_too_long",
	ClipGone: "clipboard_gone",
}

func (r Result) String() string {
	if w, ok := resultWords[r]; ok {
		return w
	}
	return "unknown"
}
