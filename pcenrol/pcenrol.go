// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pcenrol is the PC's half of the PRODUCT's enrolment (the PC side's delivery):
// what `streamer.exe install` prints for the install job (App\Support\Stream\StreamInstallPs) and
// what the server then verifies (StreamDevices::verifyEnrol).
//
// The job writes the enrol nonce (64 lowercase hex, ASCII, no byte order mark) into a file in the
// locked folder and runs
//
//	streamer.exe install -server 10.100.0.1:47901 -device <tunnel id> -grant-pub HEX -relay-pub HEX -token-file F
//
// The streamer reads and DELETES F, makes its Ed25519 device key in its store (SYSTEM only), pins
// the relay and grant keys, and prints ONE line
//
//	PLSTREAM pub=<hex> alg=ed25519 sig=<hex> version=<v> caps=<base64 json>
//
// sig = Ed25519 over StreamDevices::enrolMessage(tunnel, nonce, version):
//
//	PLSE1\ntunnel=<id>\nnonce=<hex>\nversion=<v>\n
//
// The job passes the line on only when it matches StreamInstallPs::enrolPattern(THIS release)
// whole; the server takes it only when the signature verifies over THIS job's nonce. A line
// copied from another PC or another job does not.
package pcenrol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Version: this build's release, as the product registers it. A release tag vX.Y.Z of this
// repository carries Version = "X.Y.Z" here, so the plain build command gives the release's bytes.
// Between such tags it is 0.0.0.
// It can still be set at build time: -ldflags "-X github.com/proxylinkadmin/proxylink-stream/pcenrol.Version=1.2.3".
// The install refuses to enrol with a version of another shape (the job matches the line against
// its own release).
var Version = "0.0.0"

var (
	// VersionRE: StreamInstallPs::VERSION_SHAPE.
	VersionRE = regexp.MustCompile(`\A\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\d{1,3})?\z`)
	tunnelRE  = regexp.MustCompile(`\A[1-9][0-9]{0,9}\z`)
	nonceRE   = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	wordRE    = regexp.MustCompile(`\A[a-z0-9_-]{1,24}\z`)
)

// Caps: StreamDevices::cleanCaps' closed keys and shapes (words; at most 8 encoders).
type Caps struct {
	Encoders []string `json:"encoders,omitempty"`
	Capture  string   `json:"capture,omitempty"`
	GPU      string   `json:"gpu,omitempty"`
}

func (c Caps) check() error {
	if len(c.Encoders) > 8 {
		return errors.New("pcenrol: more than 8 encoders")
	}
	for _, w := range append(append([]string{}, c.Encoders...), nonEmpty(c.Capture, c.GPU)...) {
		if !wordRE.MatchString(w) {
			return fmt.Errorf("pcenrol: caps word %q", w)
		}
	}
	return nil
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, x := range s {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ParseTunnel: the install job's -device, a tunnel id (StreamInstallPs: /\A[1-9]\d{0,9}\z/).
func ParseTunnel(s string) (int64, error) {
	if !tunnelRE.MatchString(s) {
		return 0, fmt.Errorf("pcenrol: -device must be a tunnel id, not %q", s)
	}
	return strconv.ParseInt(s, 10, 64)
}

// Message: StreamDevices::enrolMessage.
func Message(tunnel int64, nonce, version string) []byte {
	return []byte("PLSE1\ntunnel=" + strconv.FormatInt(tunnel, 10) + "\nnonce=" + nonce + "\nversion=" + version + "\n")
}

// Line: the one line the install prints.
func Line(priv ed25519.PrivateKey, tunnel int64, nonce, version string, caps Caps) (string, error) {
	if tunnel <= 0 || !nonceRE.MatchString(nonce) {
		return "", errors.New("pcenrol: no tunnel or no nonce of the product's shape")
	}
	if !VersionRE.MatchString(version) {
		return "", fmt.Errorf("pcenrol: this build's version %q is not a release version (build with -ldflags -X ...pcenrol.Version=)", version)
	}
	if err := caps.check(); err != nil {
		return "", err
	}
	cj, _ := json.Marshal(caps)
	cb := base64.StdEncoding.EncodeToString(cj)
	if cj2 := string(cj); cj2 == "{}" {
		cb = ""
	}
	if len(cj) > 1024 {
		return "", errors.New("pcenrol: caps over 1024 bytes")
	}
	sig := ed25519.Sign(priv, Message(tunnel, nonce, version))
	return "PLSTREAM pub=" + hex.EncodeToString(priv.Public().(ed25519.PublicKey)) + " alg=ed25519 sig=" + hex.EncodeToString(sig) +
		" version=" + version + " caps=" + cb, nil
}

// ReadNonceFile reads the token file, DELETES it whatever its content, and returns the nonce.
// The job writes exactly 64 ASCII hex characters; a final line break is forgiven.
func ReadNonceFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return "", err
	}
	n := strings.TrimRight(string(b), "\r\n")
	if !nonceRE.MatchString(n) {
		return "", errors.New("pcenrol: the token file holds no enrol nonce of the product's shape")
	}
	return n, nil
}
