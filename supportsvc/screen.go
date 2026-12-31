// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"fmt"
	"io"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Whose screen is shown. The person who said yes was told that the session goes on when somebody else takes the screen
// or when they sign out, so what is shown is the screen of the PC, whoever has it. Two questions, and every place in this
// package asks one of them:
//
//   - front: what may be shown now? The Windows session that has the console, and who is signed in there or that nobody
//     is. When Windows does not say, nothing is shown and nothing is typed;
//   - personInFront: is it the person who said yes? Files and the clipboard belong to that one alone. When that person
//     signs out and in again both open again for them. The same person is the same Windows
//     account, by its SID and never by a name; anybody else gets neither.
//
// Two sessions stay with what they began with, and end when it is away for AwayLimit: one that began inside Remote Desktop,
// because somebody else may sit at the console who has nothing to do with it, and one whose first person Windows did not name.
// The first is also what the tool says: where its box did not say that the session goes on (goes_on), it never does.

// screen is one thing to show: a session, and who is there. The zero value is nothing.
type screen struct {
	pin     svcpipe.Pin
	session uint32
	who     capture.SignIn
}

// firstScreen: the tool runs in session, whose person said yes. goesOn: to a box that said it.
func firstScreen(h Host, session uint32, goesOn bool) screen {
	who, active, seat := h.SignIn(session)
	switch atConsole := h.Console() == session; {
	case !atConsole && active && seat == capture.Somebody:
		return screen{svcpipe.PinRemote, session, who}
	case atConsole && goesOn && seat == capture.Somebody:
		return screen{svcpipe.PinPerson, session, who}
	}
	return screen{pin: svcpipe.PinConsole, session: session}
}

// namesWait: how long Windows is asked again who is signed in, at the start. A variable for the tests only.
var namesWait = 3 * time.Second

// follows: this support session goes on with whoever has the screen.
func (s *service) follows() bool { return s.first.pin == svcpipe.PinPerson }

func (s *service) front() screen {
	switch s.first.pin {
	case svcpipe.PinRemote:
		if who, active, seat := s.h.SignIn(s.first.session); seat == capture.Somebody && active && who == s.first.who {
			return s.first
		}
		return screen{}
	case svcpipe.PinConsole:
		if s.h.Console() == s.first.session {
			return s.first
		}
		return screen{}
	}
	at := s.h.Console()
	if at == NoSession || at == 0 {
		return screen{}
	}
	who, _, seat := s.h.SignIn(at)
	if s.h.Console() != at {
		return screen{} // it moved in between: the next look sees where to
	}
	switch seat {
	case capture.Somebody:
		return screen{svcpipe.PinPerson, at, who}
	case capture.Nobody:
		return screen{pin: svcpipe.PinNobody, session: at}
	}
	return screen{}
}

// personInFront: the person who said yes has the screen: in that first sign-in or in a later one, whose
// Windows session may have another number.
func (s *service) personInFront() (session uint32, ok bool) {
	at := s.front()
	return at.session, s.persons(at) && s.front() == at // Windows names a session's account by its number, and that can move
}

// persons: that screen is the first sign-in's, or of the same Windows account.
func (s *service) persons(of screen) bool {
	if of == s.first {
		return true
	}
	if s.account == "" || of.pin != svcpipe.PinPerson {
		return false
	}
	who, err := s.h.Account(of.session)
	return err == nil && who == s.account
}

// nameAccount: once, at the start. Without Windows' answer files and the clipboard stay with the first sign-in alone.
func (s *service) nameAccount() {
	if !s.follows() {
		return
	}
	who, err := s.h.Account(s.first.session)
	if err != nil || who == "" || s.front() != s.first {
		s.logf("support: files and the clipboard are for the first sign-in only: Windows did not name its account (%v)", err)
		return
	}
	s.account = who
}

// number: the how manieth sign-in of this support session that is, 1 = the first. 0: nobody, or not known.
func (s *service) number(of screen) uint8 {
	if of.who == (capture.SignIn{}) {
		return 0
	}
	for i, who := range s.seen {
		if who == of.who {
			return uint8(i + 1)
		}
	}
	if len(s.seen) < 255 {
		s.seen = append(s.seen, of.who)
	}
	return uint8(len(s.seen))
}

// words: for the log. No name is in it.
func (s *service) words(of screen) string {
	switch {
	case of == (screen{}):
		return "nothing: Windows does not say who has the screen"
	case of == s.first:
		return "the first person's"
	case of.pin == svcpipe.PinNobody:
		return "Windows' sign-in screen, nobody is signed in"
	case s.persons(of):
		return fmt.Sprintf("the first person's again, in a new sign-in (number %d of this support session)", s.number(of))
	}
	return fmt.Sprintf("another sign-in's (number %d of this support session)", s.number(of))
}

// personOnly: files are the first person's. For everybody else Windows' side of them answers as if nobody were there.
type personOnly struct {
	Files
	may func() (session uint32, ok bool)
}

// open: Windows is asked about the session where that person is now. Files looks at the account once more, on the
// very token a process gets.
func (f personOnly) open() bool {
	at, ok := f.may()
	if ok {
		f.At(at)
	}
	return ok
}

func (f personOnly) Person() (string, error) {
	if !f.open() {
		return "", xfer.ErrNoUser
	}
	return f.Files.Person()
}

func (f personOnly) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	if !f.open() {
		return nil, nil, nil, xfer.ErrNoUser
	}
	return f.Files.StartHelper()
}

func (f personOnly) StartActor(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	if !f.open() {
		return nil, nil, nil, xfer.ErrNoUser
	}
	return f.Files.StartActor(user)
}

func (f personOnly) StartActorFull(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	if !f.open() {
		return nil, nil, nil, xfer.ErrNoUser
	}
	return f.Files.StartActorFull(user)
}
