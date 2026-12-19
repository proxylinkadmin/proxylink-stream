// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pcleg is the media half of the PC leg in shape B: plain RTP and
// RTCP over UDP inside WireGuard, protected by SRTP whose keys come from the
// authenticated control connection. No ICE, no DTLS,
// no SCTP on this leg.
//
// Why SRTP when WireGuard already encrypts: WireGuard authenticates the
// MACHINE. Any local process on the PC can send UDP from the PC's VPN address.
// Without a key per session such a process could put frames into the
// technician's picture and into a recording kept as evidence. With SRTP keyed
// from the control connection's handshake, a datagram that was not made with
// this session's key fails authentication at our server and is dropped
// before any parser of the payload sees it.
package pcleg

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
	"golang.org/x/crypto/hkdf"
)

const (
	Profile = srtp.ProtectionProfileAes128CmHmacSha1_80
	// ReplayWindow: a retransmission is the same packet index sent again, and
	// can arrive far behind the newest packet on a paced key frame. 64 (the
	// default) refused some of them in the first test.
	ReplayWindow = 4096
	// SendTimeExt is our one-byte header extension id on the PC leg: the PC's
	// pacer stamps the moment each packet leaves, in microseconds of its own
	// monotonic clock (mod 2^32). Our server compares it with the arrival time
	// to see queueing on the line. Both ends are ours, so no SDP names it.
	SendTimeExt = 1
)

// Keys are the SRTP master keys of one session, one per direction.
type Keys struct {
	PCToRelayKey, PCToRelaySalt []byte
	RelayToPCKey, RelayToPCSalt []byte
}

// Derive: HKDF over the control connection's media secret and the session id.
// Both ends compute the same keys; no key travels on any wire.
func Derive(mediaSecret [32]byte, session [16]byte) (Keys, error) {
	kl, _ := Profile.KeyLen()
	sl, _ := Profile.SaltLen()
	r := hkdf.New(sha256.New, mediaSecret[:], session[:], []byte("pls1 srtp v1"))
	b := make([]byte, 2*(kl+sl))
	if _, err := io.ReadFull(r, b); err != nil {
		return Keys{}, err
	}
	return Keys{
		PCToRelayKey: b[:kl], PCToRelaySalt: b[kl : kl+sl],
		RelayToPCKey: b[kl+sl : 2*kl+sl], RelayToPCSalt: b[2*kl+sl:],
	}, nil
}

// Contexts returns (encrypt, decrypt) for one end.
func (k Keys) Contexts(pcSide bool) (enc, dec *srtp.Context, err error) {
	outK, outS, inK, inS := k.RelayToPCKey, k.RelayToPCSalt, k.PCToRelayKey, k.PCToRelaySalt
	if pcSide {
		outK, outS, inK, inS = k.PCToRelayKey, k.PCToRelaySalt, k.RelayToPCKey, k.RelayToPCSalt
	}
	if enc, err = srtp.CreateContext(outK, outS, Profile); err != nil {
		return nil, nil, err
	}
	dec, err = srtp.CreateContext(inK, inS, Profile, srtp.SRTPReplayProtection(ReplayWindow), srtp.SRTCPReplayProtection(ReplayWindow))
	return enc, dec, err
}

// Stamp writes the send time into a COPY of the header (the cached packet is
// shared with the retransmission cache) and returns it.
func Stamp(h rtp.Header, since time.Time, now time.Time) rtp.Header {
	h.Extensions = append([]rtp.Extension(nil), h.Extensions...)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(now.Sub(since).Microseconds()))
	_ = h.SetExtension(SendTimeExt, b[:])
	return h
}

// SendTime reads the stamp: microseconds of the PC's clock (mod 2^32).
func SendTime(h *rtp.Header) (uint32, bool) {
	b := h.GetExtension(SendTimeExt)
	if len(b) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

// Unwrap turns the 32-bit stamps into a running 64-bit count.
type Unwrap struct {
	have bool
	last uint32
	high int64
}

func (u *Unwrap) Next(v uint32) int64 {
	if !u.have {
		u.have, u.last = true, v
		return int64(v)
	}
	d := int32(v - u.last)
	if d > 0 {
		if v < u.last {
			u.high += 1 << 32
		}
		u.last = v
		return u.high + int64(v)
	}
	// an older stamp (a late packet): place it before the newest
	return u.high + int64(u.last) + int64(d)
}
