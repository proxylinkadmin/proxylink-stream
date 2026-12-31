// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcctl

import "strings"

// What a Remote Support session adds to the control connection. Both ways it is a Stop outside of what a Stop means
// for a picture, so a side from before it does nothing wrong with it: a PC with no session ignores a Stop, and a server
// ends the connection of a PC that says it is over, which it is.

// SupportOver: the server's Stop, as its whole text, just before it drops a support PC for good.
const SupportOver = "over"

// supportOver: the PC's Stop: the support session is over there, and nobody but this connection can say it.
const supportOver = "over:"

// OverPayload: the PC's word, with one of the exit words of the support service.
func OverPayload(why string) []byte { return []byte(supportOver + why) }

// ParseOver: is a PC's Stop that word, and why?
func ParseOver(p []byte) (why string, ok bool) {
	why, ok = strings.CutPrefix(string(p), supportOver)
	return why, ok && len(why) > 0 && len(why) <= 32
}

// Whose screen a support PC shows (Hello.Whose). Only what Windows said, and no name.
const (
	WhoseFirst  = "first"  // the sign-in that was asked and said yes
	WhoseNobody = "nobody" // Windows' sign-in screen, nobody is signed in
	WhoseOther  = "other"  // another sign-in: Hello.Person says the how manieth of this support session
)

// ScreenGivenUp: the PC's Stop when somebody else has got the screen, or nobody is signed in any more: the picture ends, the
// session does not. The next worker shows what is there then.
const ScreenGivenUp = "another Windows session has the console"
