// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package devkey is the streamer's own identity on the PC:
// an Ed25519 key made ON the PC the first time the service runs,
// whose private half only SYSTEM can read. The public half is enrolled once
// with our server; the server's key is pinned at the same moment.
//
// Files in the store's folder:
//
//	device.key   private seed (hex)              SYSTEM only           (secret)
//	relay.pub    the server's key, pinned        SYSTEM + Administrators
//	grant.pub    the authorise step's key        SYSTEM + Administrators
//	config.json  server address, device id      SYSTEM + Administrators
//	enrol.token  one-time token from the install SYSTEM + Administrators, deleted after enrolment
//
// The folder is C:\Program Files\ProxyLink Stream\store (paths.go),
// inside the install root, which only an administrator can create in Program
// Files. Both are BORN with a protected DACL and owner Administrators (the
// rules of ProxyLink's agent folder); the store is SYSTEM and Administrators only, the key file is
// created with a DACL that names SYSTEM alone. An existing folder is refused
// when it is a reparse point or owned by anyone but SYSTEM or Administrators:
// never adopted. Earlier versions kept the store in C:\ProgramData\ProxyLink\stream,
// where a standard user who made C:\ProgramData\ProxyLink first blocked the
// install.
//
// Production would not keep the private half in a file at all: a CNG key in
// the Microsoft Platform Crypto Provider (TPM, non-exportable) where the PC
// has a TPM, else a machine key in the Software Key Storage Provider whose
// key-file DACL names SYSTEM only; the folder would be the agent's locked one
// (C:\Program Files\ProxyLink). Not built.
package devkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	FileKey    = "device.key"
	FileRelay  = "relay.pub"
	FileGrant  = "grant.pub"
	FileConfig = "config.json"
	FileToken  = "enrol.token"
	// FileSession: "running" or "none", written by the worker (status reads it for the update job).
	FileSession = "session.state"
	// FileEncoder: what the worker remembers of H.264 on this PC (cmd/streamer/remember.go).
	FileEncoder = "encoder.json"
)

// ProtocolProduct: Config.Protocol of a PC the product's install job installed.
const ProtocolProduct = "product"

// Config is what the install writes and the service reads.
type Config struct {
	Server string `json:"server"` // our control address, e.g. 10.100.0.1:17839
	Device string `json:"device"`
	// Product: written by the product's install (`install -relay-pub`). Tunnel
	// is the install job's -device; Device is then "t<tunnel>". Protocol "product" = the ProxyLink
	// server's PLSG grants only. Absent = the older relay protocol and its binary grant.
	Tunnel   int64  `json:"tunnel,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	// Worker options (for testing): encoder knobs that are not the server's choice.
	Options map[string]string `json:"options,omitempty"`
}

type Store struct{ Dir string }

var ErrNoKey = errors.New("devkey: no device key yet")

func (s Store) path(name string) string { return filepath.Join(s.Dir, name) }

// Prepare makes or checks the folder (platform file).
func (s Store) Prepare() error { return prepare(s.Dir) }

// DeviceKey returns the device key, making it if there is none.
func (s Store) DeviceKey(create bool) (ed25519.PrivateKey, bool, error) {
	b, err := os.ReadFile(s.path(FileKey))
	if err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
		clear(b) // (the trimmed string copy is Go's and cannot be zeroed)
		if err != nil || len(seed) != ed25519.SeedSize {
			clear(seed)
			return nil, false, errors.New("devkey: the key file is damaged")
		}
		k := ed25519.NewKeyFromSeed(seed)
		clear(seed)
		return k, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !create {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, ErrNoKey
		}
		return nil, false, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	if err := writeNew(s.path(FileKey), []byte(hex.EncodeToString(priv.Seed())+"\n"), true); err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

// WritePublic writes a non-secret file (replacing it).
func (s Store) WritePublic(name string, data []byte) error {
	_ = os.Remove(s.path(name))
	return writeNew(s.path(name), data, false)
}

// ReplacePublic writes a non-secret file ATOMICALLY: a new file (CREATE_NEW,
// its own ACL) beside it, then a rename over the old one (Windows: MoveFileEx with
// MOVEFILE_REPLACE_EXISTING). A reader sees the old content or the new, never no file; on any
// failure the old file stays as it was and the error is returned (WritePublic removed first, so a
// reader holding the file made the remove fail AND the create fail, and the old word stayed).
func (s Store) ReplacePublic(name string, data []byte) error {
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return err
	}
	tmp := s.path(name + ".new-" + hex.EncodeToString(r[:]))
	if err := writeNew(tmp, data, false); err != nil {
		return err
	}
	var err error
	for i := 0; i < 5; i++ { // a reader that opened without delete sharing holds it for a moment
		if err = replaceHook(tmp, s.path(name)); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return err
}

// replaceHook: os.Rename (tests replace it to make the rename fail).
var replaceHook = os.Rename

// Read: a file of the store. On Windows it is opened with delete sharing, so a reader (`status`)
// never blocks ReplacePublic's rename.
func (s Store) Read(name string) ([]byte, error) { return readShared(s.path(name)) }
func (s Store) Remove(name string) error         { return os.Remove(s.path(name)) }

func (s Store) ReadKey(name string) (ed25519.PublicKey, error) {
	b, err := s.Read(name)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("devkey: " + name + " is not a public key")
	}
	return ed25519.PublicKey(raw), nil
}

func (s Store) Config() (Config, error) {
	var c Config
	b, err := s.Read(FileConfig)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}
