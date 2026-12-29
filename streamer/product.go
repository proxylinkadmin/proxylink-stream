// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

// Product: what a PC installed by the product's install job knows of itself.
type Product struct {
	Tunnel int64 // the install job's -device
}

// ProductDeviceID: the product's device id for a tunnel (StreamDevices::deviceId, ingest's
// ValidDeviceID): "t" and the tunnel id. pcctl's handshake carries it.
func ProductDeviceID(tunnel int64) string { return "t" + strconv.FormatInt(tunnel, 10) }

// ProductSkew: no slack on a product grant's expiry. Its validity is relative to the PC's own
// nonce on the PC's own monotonic clock: there is no clock skew to forgive.
const ProductSkew = 0

// ReleaseWait: how long a product Start waits for a session the server just stopped to let go.
const ReleaseWait = 3 * time.Second

// checked: a verified grant, whichever format it came in.
type checked struct {
	Rights grant.Rights
	expiry time.Time
	link   uint64
	open   func(*ecdh.PrivateKey) ([]byte, error)
}

func (a *Agent) skew() time.Duration {
	if a.cfg.ofProduct() {
		return ProductSkew
	}
	return a.cfg.GrantSkew
}

// verify: the ONE place a grant is checked in the worker. want: grant.Start for the first grant of
// a session (a renew there is refused), grant.Renew for every later one (a second start is
// refused). link: what the Start named (0 in the product: any) or, for a renew, what the start
// grant named.
func (a *Agent) verify(pd *pending, wire []byte, want grant.Kind, link uint64) (checked, error) {
	if a.cfg.Support != nil {
		return a.verifySupport(pd, wire, want)
	}
	if a.cfg.Product == nil {
		g, err := grant.Verify(a.cfg.GrantPub, pd.nonce, a.cfg.Device, pd.boxP, wire, want, pd.start.Session, link, time.Now(), a.cfg.GrantSkew)
		if err != nil {
			return checked{}, err
		}
		return checked{Rights: g.Rights, expiry: time.Unix(g.Expiry, 0), link: g.Link,
			open: func(b *ecdh.PrivateKey) ([]byte, error) { return grant.OpenKey(g, b) }}, nil
	}
	if link > 1<<62 {
		return checked{}, plsg.ErrNotThis
	}
	g, err := plsg.Verify(a.cfg.GrantPub, wire, plsg.Expect{Tunnel: a.cfg.Product.Tunnel, KeySHA: plsg.KeySHA(a.cfg.Priv.Public().(ed25519.PublicKey)),
		Session: pd.start.Session, Link: int64(link), Nonce: pd.nonce, Box: pd.boxP, Kind: want, IssuedAt: pd.at, Now: time.Now()})
	if err != nil {
		return checked{}, err
	}
	return checked{Rights: g.Rights, expiry: g.Expiry, link: uint64(g.Link),
		open: func(b *ecdh.PrivateKey) ([]byte, error) { return plsg.OpenKey(g, b) }}, nil
}

// NonceSource (product): a PCService that mints the nonce a grant is
// signed over. The SERVICE then takes a grant over it once and counts its validity from its own
// issue time, so an old grant cannot be replayed to it. svcpipe.Client is one.
type NonceSource interface {
	Nonce(kind grant.Kind) ([grant.NonceLen]byte, error)
}

var errServiceNonce = errors.New("the service gave no nonce")

// serviceMintsNonces: product mode with a service that mints nonces.
func (a *Agent) serviceMintsNonces() bool {
	_, ok := a.cfg.Service.(NonceSource)
	return a.cfg.ofProduct() && ok
}

// newNonce: in product mode with a service that mints nonces, the service's; else the worker's
// own (the older relay protocol, a worker without its service: its notice then fails anyway, and tests).
func (a *Agent) newNonce(kind grant.Kind) ([grant.NonceLen]byte, error) {
	if a.serviceMintsNonces() {
		n, err := a.cfg.Service.(NonceSource).Nonce(kind)
		if err != nil {
			return n, fmt.Errorf("%w: %v", errServiceNonce, err)
		}
		return n, nil
	}
	return grant.NewNonce()
}

// forgetKeys: the session's input key is zeroed when the session ended.
// (The X25519 box key is an opaque crypto/ecdh value Go cannot zero; it is dropped.)
func (x *sess) forgetKeys() {
	x.seatMu.Lock()
	one := x.first0
	x.seatMu.Unlock()
	if one == nil { // it ended before anybody was in: nobody else has the key
		clear(x.key)
	} else {
		one.forgetKey() // also when they left before the picture's end
	}
	for _, s := range x.everybody() {
		s.forgetKey()
	}
}

// ErrGrantRanOut: the session's newest verified grant ran out: the PC stops by itself.
var ErrGrantRanOut = errors.New("grant ran out: no renew verified in time")

// expiryWatch (product only): the PC stops capturing BY ITSELF when its grant runs out, whatever
// the server does.
func (x *sess) expiryWatch() {
	if !x.a.cfg.ofProduct() {
		return
	}
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-x.ctx.Done():
			return
		case <-t.C:
		}
		for _, s := range x.everybody() { // each person's own; the last one's is the picture's
			if time.Now().After(s.gs.deadline()) {
				x.endSeat(s, asRevoke(ErrGrantRanOut))
			}
		}
	}
}
