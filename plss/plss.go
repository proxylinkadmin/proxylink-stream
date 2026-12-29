// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package plss is the PC's side of the SUPPORT grant: the PLSS2 text the product signs for a PC that
// takes part in one Remote Support session, and nothing longer. It is a parser of its own, apart from
// package plsg (the grant of a managed PC), so that neither side can ever take the other's grant: a
// PLSG text is refused here by its first line, and a PLSS text is refused by plsg by its first line.
//
// The signed bytes, one key=value per line in this one order, each ended by LF:
//
//	PLSS2\nsupport=..\nkey=..\nsession=..\nrights=screen,input\nvalid=..\nnonce=..\nwho=..\nteam=..\n
//	kind=start|renew\nbox=..\nsbox=..\nsealed=..\n
//
// The rights line is screen,input and then files, clipboard, both in that order, or neither: what was agreed
// for the session.
//
// On the wire: the text, then the 64-byte Ed25519 signature. There is no PLSS1.
//
// What the PC checks (Verify), each against what IT knows, never against the grant itself:
//
//	signature  by the grant key the support tool was built with
//	support    the support session's id from config.json
//	key        sha256 of THIS service's own in-memory public key
//	session    the session of the Start it answers, a lowercase dashed uuid v4
//	rights     exactly one of the four lines below. Whether this session may have files or the clipboard
//	           at all is the caller's to know
//	valid      1 to 360 seconds from the moment the PC issued its nonce, by the PC's own clock
//	nonce      the 32 bytes this PC sent for this start or renew, used once (the caller forgets it)
//	who, team  letters of any script, marks, numbers, space and . & -; who is never empty
//	kind       start for a session's first grant, renew for every later one
//	box        this session's own X25519 key; a start carries sbox and sealed, a renew neither
package plss

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/plsg"
)

const (
	// Label is the first line.
	Label = "PLSS2"
	// The four values the rights line may have. The clipboard is one word for both directions.
	Rights               = "screen,input"
	RightsFiles          = "screen,input,files"
	RightsClipboard      = "screen,input,clipboard"
	RightsFilesClipboard = "screen,input,files,clipboard"
	// MaxMessage: bytes of text.
	MaxMessage = 1024
	// MaxValid: seconds.
	MaxValid = 360
)

// Order: the lines after the label.
var Order = []string{"support", "key", "session", "rights", "valid", "nonce", "who", "team", "kind", "box", "sbox", "sealed"}

// What the four lines mean to the streamer. Clipboard: both directions.
const (
	Clipboard             = grant.ClipToPC | grant.ClipFromPC
	Granted               = grant.View | grant.Input
	GrantedFiles          = Granted | grant.Files
	GrantedClipboard      = Granted | Clipboard
	GrantedFilesClipboard = GrantedFiles | Clipboard
)

var rights = map[string]grant.Rights{Rights: Granted, RightsFiles: GrantedFiles,
	RightsClipboard: GrantedClipboard, RightsFilesClipboard: GrantedFilesClipboard}

var (
	idRE    = regexp.MustCompile(`\A[1-9][0-9]{0,17}\z`)
	hex64RE = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	hex96RE = regexp.MustCompile(`\A[0-9a-f]{96}\z`)
	validRE = regexp.MustCompile(`\A[1-9][0-9]{0,2}\z`)
)

var (
	ErrLabel     = errors.New("plss: not a support grant")
	ErrShape     = errors.New("plss: a support grant out of shape")
	ErrSignature = errors.New("plss: the signature is not the grant key's")
	ErrNotThis   = errors.New("plss: not for this support session, key, session, nonce or box")
	ErrKind      = errors.New("plss: a start where a renew is due, or a renew where a start is due")
	ErrExpired   = errors.New("plss: the grant's time is over")
	ErrKey       = errors.New("plss: the input key does not open")
)

// Grant is a verified (or, from Parse, a merely well-formed) support grant.
type Grant struct {
	Support   int64
	KeySHA    string
	Session   [16]byte
	Rights    grant.Rights // one of the four Granted above
	Valid     time.Duration
	Nonce     [32]byte
	Who, Team string
	Kind      grant.Kind
	Box       [32]byte
	SBox      [32]byte // start
	Sealed    [grant.SealedLen]byte
	Expiry    time.Time // set by Verify: IssuedAt + Valid
}

// Expect: what the PC knows.
type Expect struct {
	Support  int64
	KeySHA   string // plsg.KeySHA of this service's public key
	Session  [16]byte
	Nonce    [32]byte
	Box      [32]byte
	Kind     grant.Kind
	IssuedAt time.Time // when the PC issued Nonce
	Now      time.Time
}

// Split: the text and its signature.
func Split(wire []byte) (msg, sig []byte, ok bool) {
	n := len(wire) - ed25519.SignatureSize
	if n <= 0 || n > MaxMessage {
		return nil, nil, false
	}
	return wire[:n], wire[n:], true
}

// Parse reads a text strictly. It says nothing about who signed it.
func Parse(msg []byte) (Grant, error) {
	var g Grant
	if !strings.HasPrefix(string(msg), Label+"\n") {
		return g, ErrLabel
	}
	if len(msg) > MaxMessage || !utf8.Valid(msg) || msg[len(msg)-1] != '\n' {
		return g, ErrShape
	}
	lines := strings.Split(string(msg[:len(msg)-1]), "\n")[1:]
	if len(lines) != len(Order) {
		return g, ErrShape
	}
	f := map[string]string{}
	for i, k := range Order {
		v, ok := strings.CutPrefix(lines[i], k+"=")
		if !ok {
			return g, ErrShape
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f { // a CR is here
				return g, ErrShape
			}
		}
		f[k] = v
	}
	if !idRE.MatchString(f["support"]) || !hex64RE.MatchString(f["key"]) || rights[f["rights"]] == 0 ||
		!validRE.MatchString(f["valid"]) || !hex64RE.MatchString(f["nonce"]) || !hex64RE.MatchString(f["box"]) ||
		!plsg.ValidNoticeWord(f["who"], false) || !plsg.ValidNoticeWord(f["team"], true) {
		return g, ErrShape
	}
	var ok bool
	if g.Session, ok = plsg.ParseSessionID(f["session"]); !ok {
		return g, ErrShape
	}
	switch f["kind"] {
	case "start":
		g.Kind = grant.Start
		if !hex64RE.MatchString(f["sbox"]) || !hex96RE.MatchString(f["sealed"]) {
			return g, ErrShape
		}
	case "renew":
		g.Kind = grant.Renew
		if f["sbox"] != "" || f["sealed"] != "" {
			return g, ErrShape
		}
	default:
		return g, ErrShape
	}
	// every shape below was matched above: none of these can fail
	g.Support, _ = strconv.ParseInt(f["support"], 10, 64)
	v, _ := strconv.Atoi(f["valid"])
	if v > MaxValid {
		return g, ErrShape
	}
	g.Valid = time.Duration(v) * time.Second
	g.KeySHA, g.Who, g.Team, g.Rights = f["key"], f["who"], f["team"], rights[f["rights"]]
	for to, from := range map[*[32]byte]string{&g.Nonce: f["nonce"], &g.Box: f["box"], &g.SBox: f["sbox"]} {
		b, _ := hex.DecodeString(from)
		copy(to[:], b)
	}
	b, _ := hex.DecodeString(f["sealed"])
	copy(g.Sealed[:], b)
	return g, nil
}

// Verify: the PC's whole check of what came on the wire.
func Verify(pub ed25519.PublicKey, wire []byte, e Expect) (Grant, error) {
	msg, sig, ok := Split(wire)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Grant{}, ErrShape
	}
	g, err := Parse(msg)
	if err != nil {
		return Grant{}, err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return Grant{}, ErrSignature
	}
	if g.Support != e.Support || g.KeySHA != e.KeySHA || g.Session != e.Session || g.Nonce != e.Nonce || g.Box != e.Box {
		return Grant{}, ErrNotThis
	}
	if g.Kind != e.Kind {
		return Grant{}, ErrKind
	}
	g.Expiry = e.IssuedAt.Add(g.Valid)
	if e.Now.After(g.Expiry) {
		return Grant{}, ErrExpired
	}
	return g, nil
}

// OpenKey: the session's input key, sealed to this session's box key. Only a start carries one.
func OpenKey(g Grant, box *ecdh.PrivateKey) ([]byte, error) {
	if g.Kind != grant.Start || box == nil {
		return nil, ErrKey
	}
	k, err := grant.OpenKey(grant.Grant{Session: g.Session, Kind: grant.Start, Rights: g.Rights, ServerBox: g.SBox, Sealed: g.Sealed}, box)
	if err != nil {
		return nil, ErrKey
	}
	return k, nil
}

// Message: the text of these fields, for labs and tests only (the product signs). Nothing is checked:
// a test may build a grant that must be refused.
func Message(f map[string]string) []byte {
	var b strings.Builder
	b.WriteString(Label + "\n")
	for _, k := range Order {
		b.WriteString(k + "=" + f[k] + "\n")
	}
	return []byte(b.String())
}
