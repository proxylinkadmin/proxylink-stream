// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package inputkey is the seal of a session's INPUT KEY to the PC, as the
// server makes it and the PC's streamer opens it (grant.OpenKey, the same
// bytes). The streamer binary does not link it: it is the Go reference of the
// server's side, used by the tests (see plsg/testdata/input-keys.json).
//
// The seal, for one session:
//
//	eph = a fresh X25519 key pair (the server's, per start grant)
//	shared = X25519(eph, the PC's box key for this session)
//	k = HKDF-SHA256(secret shared, salt session(16), info Label | eph.pub | pcBox)
//	sealed = ChaCha20-Poly1305(k, nonce 12 zero bytes, the input key, AD session(16))
//
// A zero nonce is safe: every seal uses a new ephemeral key, so k is never used twice. The grant
// (PLSG2) signs the PC's box key, eph.pub and sealed, so a box key swapped on the way costs the
// session and never the input key.
package inputkey

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	Label     = "proxylink-stream-input-key-seal-v1"
	KeyLen    = 32
	BoxLen    = 32
	SealedLen = KeyLen + chacha20poly1305.Overhead
	// IngestLabel: package input's ingestLabel (IngestKey = HMAC-SHA256(input key, IngestLabel)).
	IngestLabel = "proxylink input ingest key v1"
)

var ErrKey = errors.New("inputkey: the input key does not open")

func wrap(shared []byte, session [16]byte, serverBox, pcBox []byte) ([]byte, error) {
	info := append(append([]byte(Label), serverBox...), pcBox...)
	k := make([]byte, chacha20poly1305.KeySize)
	_, err := io.ReadFull(hkdf.New(sha256.New, shared, session[:], info), k)
	return k, err
}

// SealWith: the seal with a given ephemeral private key (the fixture; Seal makes a fresh one).
func SealWith(eph *ecdh.PrivateKey, pcBox [BoxLen]byte, session [16]byte, key []byte) (serverBox [BoxLen]byte, sealed [SealedLen]byte, err error) {
	if len(key) != KeyLen {
		return serverBox, sealed, errors.New("inputkey: the input key is 32 bytes")
	}
	peer, err := ecdh.X25519().NewPublicKey(pcBox[:])
	if err != nil {
		return serverBox, sealed, err
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return serverBox, sealed, err
	}
	copy(serverBox[:], eph.PublicKey().Bytes())
	k, err := wrap(shared, session, serverBox[:], pcBox[:])
	if err != nil {
		return serverBox, sealed, err
	}
	a, _ := chacha20poly1305.New(k)
	copy(sealed[:], a.Seal(nil, make([]byte, chacha20poly1305.NonceSize), key, session[:]))
	return serverBox, sealed, nil
}

func Seal(pcBox [BoxLen]byte, session [16]byte, key []byte) ([BoxLen]byte, [SealedLen]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return [BoxLen]byte{}, [SealedLen]byte{}, err
	}
	return SealWith(eph, pcBox, session, key)
}

// Open: the PC's side.
func Open(pcPriv *ecdh.PrivateKey, session [16]byte, serverBox [BoxLen]byte, sealed []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(serverBox[:])
	if err != nil {
		return nil, ErrKey
	}
	shared, err := pcPriv.ECDH(peer)
	if err != nil {
		return nil, ErrKey
	}
	k, err := wrap(shared, session, serverBox[:], pcPriv.PublicKey().Bytes())
	if err != nil {
		return nil, ErrKey
	}
	a, _ := chacha20poly1305.New(k)
	key, err := a.Open(nil, make([]byte, chacha20poly1305.NonceSize), sealed, session[:])
	if err != nil || len(key) != KeyLen {
		return nil, ErrKey
	}
	return key, nil
}

// IngestKey: what the ProxyLink server gives ingest (package input's IngestKey, written again here so the
// fixture test can hold the two equal).
func IngestKey(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(IngestLabel))
	return m.Sum(nil)
}
