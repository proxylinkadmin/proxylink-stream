// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"crypto/ed25519"
	"math/rand"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// WorkerOptions: the encoder options of a support worker, the same as on a managed PC. They are not
// in config.json: nothing there can change them.
//
// max_kpx: a screen of more than 2.1 million pixels is shown as a smaller picture.
var WorkerOptions = map[string]string{"h264_own_rc": "1", "h264_rc_start": "50", "max_kpx": "2100"}

// shownFor: so long one answer of Windows to "who is signed in there" serves a worker: it is asked before every movement of
// the mouse and twice for every picture, and it is a call to another process. The service asks for itself.
const shownFor = 50 * time.Millisecond

// remembered: ask, at most once in d.
func remembered(d time.Duration, now func() time.Time, ask func() bool) func() bool {
	var mu sync.Mutex
	var at time.Time
	var yes bool
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if t := now(); at.IsZero() || t.Sub(at) >= d || t.Before(at) {
			yes, at = ask(), t
		}
		return yes
	}
}

// TuneWorker makes a worker's config that of a support session: who it is, from the service's pipe,
// and the rules of package streamer's Support. console: the active console session now.
func TuneWorker(c *streamer.Config, svc *svcpipe.Client, id svcpipe.SupportIdentity, console func() uint32) {
	c.Server = id.Ingest
	c.Device = streamer.SupportDeviceID(id.ID)
	c.Priv = ed25519.NewKeyFromSeed(id.Seed[:])
	c.RelayPub = append(ed25519.PublicKey(nil), id.RelayPub[:]...)
	c.GrantPub = append(ed25519.PublicKey(nil), id.GrantPub[:]...)
	c.Product = nil
	c.Service = svc
	c.Support = &streamer.Support{ID: id.ID, Session: id.Session, Console: console,
		Redial: func() time.Duration { return Redial(rand.Int63n) }, Link: svc.Link, OnLetGo: svc.OnLetGo, OnOver: svc.OnOver}
	c.Support.Shown = shownOf(id, console, time.Now, capture.SignIn(id.SignIn).Shows, capture.SignIn(id.SignIn).At, capture.AtSignInScreen)
	switch {
	case id.Pin == svcpipe.PinNobody:
		c.Support.Whose = pcctl.WhoseNobody
	case id.Person == 1:
		c.Support.Whose, c.Support.Person = pcctl.WhoseFirst, 1
	case id.Person > 1:
		c.Support.Whose, c.Support.Person = pcctl.WhoseOther, int(id.Person)
	}
}

// shownOf: is the screen this worker is pinned to there now? The console is a number Windows has at hand and is asked every
// time. So is all of the sign-in screen: the session it is in becomes the session of the person who signs in.
func shownOf(id svcpipe.SupportIdentity, console func() uint32, now func() time.Time, shows, at, nobody func(uint32) bool) func() bool {
	atConsole := func() bool { return console() == id.Session }
	switch id.Pin {
	case svcpipe.PinRemote:
		return remembered(shownFor, now, func() bool { return shows(id.Session) })
	case svcpipe.PinPerson:
		same := remembered(shownFor, now, func() bool { return at(id.Session) })
		return func() bool { return atConsole() && same() }
	case svcpipe.PinNobody:
		return func() bool { return atConsole() && nobody(id.Session) && atConsole() }
	}
	return atConsole
}
