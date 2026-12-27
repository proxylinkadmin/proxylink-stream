// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"crypto/ed25519"
	"math/rand"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/streamer"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// WorkerOptions: the encoder options of a support worker, the same as on a managed PC. They are not
// in config.json: nothing there can change them.
//
// max_kpx: a screen of more than 2.1 million pixels is shown as a smaller picture.
var WorkerOptions = map[string]string{"h264_own_rc": "1", "h264_rc_start": "50", "max_kpx": "2100"}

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
		Redial: func() time.Duration { return Redial(rand.Int63n) }, Link: svc.Link, OnLetGo: svc.OnLetGo}
}
