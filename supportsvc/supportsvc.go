// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package supportsvc is the temporary Windows service of ONE Remote Support session.
//
// On a managed PC the streamer is installed and stays. Here it is not: a support tool that the person
// at the PC started writes this program into a folder only administrators may write to, registers the
// service and starts it before it installs anything else. The service watches that tool, and removes
// everything the tool brought when it is gone (guard.go, leftovers.go). When config.json comes it makes its
// key in memory, hands the public half back in pub.bin, dials our server through the tunnel the tool set
// up, and ends with an exit code that says why. The tool removes the service at the end.
//
// Everything that decides is in this package without Windows (Run with a Host), so it is tested on any
// machine. run_windows.go is what asks Windows.
//
// The worker this service starts runs as SYSTEM in the console session and is NOT a sandbox: the
// limits below are rules it keeps, not walls around it. The PC may also run the customer's own
// UltraVNC. We never touch it.
package supportsvc

// The names. A managed PC's service is ProductName, in another folder: never these.
const (
	ServiceName = "ProxyLinkSupportStream"
	Folder      = `C:\Program Files\ProxyLink Support\stream`
	ExeName     = "streamer.exe"
	Verb        = "support-service"
	ConfigName  = "config.json"
	PubName     = "pub.bin"

	ProductName = "ProxyLinkStream" // a managed PC's service: it refuses to run beside it
)

// Why the service stopped: its service-specific exit code, a closed list. The tool reads it from the
// service manager; nothing else crosses.
const (
	ExitPersonEnd    uint32 = 1 // the person pressed End session
	ExitToolGone     uint32 = 2 // the tool that started us is gone
	ExitExpired      uint32 = 3 // the support session's time is up
	ExitNoRenewal    uint32 = 4 // the grant ran out while our server was connected and no stop came
	ExitNoIngest     uint32 = 5 // our server was not reached
	ExitRefused      uint32 = 6 // the config, the parent or the product check, or a grant it must refuse
	ExitSessionMoved uint32 = 7 // another Windows user took the console for 30 s
	ExitStopped      uint32 = 8 // the tool, or somebody else, stopped the service
	// ExitCrash is on no list on purpose: it reads as "crash", as every other code does, 0 included.
	ExitCrash uint32 = 99
)

type ending struct {
	word   string
	ends   bool   // before ready: the whole support session ends
	reason string // before ready, when it does not end: why the stream did not start
}

var endings = map[uint32]ending{
	ExitPersonEnd:    {"person_end", true, ""},
	ExitToolGone:     {"tool_gone", true, ""},
	ExitExpired:      {"expired", true, ""},
	ExitNoRenewal:    {"no_renewal", false, "crash"},
	ExitNoIngest:     {"no_ingest", false, "blocked_out"},
	ExitRefused:      {"refused", false, "start_failed"},
	ExitSessionMoved: {"session_moved", true, ""},
	ExitStopped:      {"stopped", true, ""},
}

func endingOf(code uint32) ending {
	if e, ok := endings[code]; ok {
		return e
	}
	return ending{word: "crash", reason: "crash"} // it stopped without saying why: not on purpose
}

// Why names an exit code.
func Why(code uint32) string { return endingOf(code).word }

// EndsSession: does this exit end the whole support session? After ready every exit does: the key was
// in memory and a new service would have another one. byTool: the tool itself asked for the stop.
func EndsSession(code uint32, ready, byTool bool) bool {
	if ready {
		return true
	}
	if code == ExitStopped && byTool {
		return false
	}
	return endingOf(code).ends
}

// Reason: before ready, why the stream did not start ("" = none: the session ends, or the tool stopped
// it and knows). productPresent: a refusal because this PC has our managed product.
func Reason(code uint32, productPresent bool) string {
	if code == ExitRefused && productPresent {
		return "product_present"
	}
	return endingOf(code).reason
}
