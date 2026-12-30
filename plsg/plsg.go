// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package plsg is the PC's side of the PRODUCT's session grant: the PLSG1 and
// PLSG2 text that the ProxyLink server signs and ingest relays
// unchanged (the text, then the 64-byte Ed25519 signature, as
// ONE pcctl Grant message). It replaces the older binary grant (package grant) on a PC
// installed by the product's install job; the older relay protocol keeps the binary one.
//
// The signed bytes, one key=value per line in a FIXED order, closed shapes:
//
//	PLSG1\ntunnel=..\nkey=..\nsession=..\nlink=..\nrights=..\nvalid=..\nnonce=..\nwho=..\nteam=..\n
//	PLSG2\n...the same nine lines...\nkind=start|renew\nbox=..\nsbox=..\nsealed=..\n
//
// What the PC checks (Verify), each against what IT knows, never against the grant itself:
//
//	signature  Ed25519 by the grant key pinned at install (-grant-pub)
//	tunnel     the tunnel id the install job gave (-device)
//	key        sha256 of THIS PC's own device public key (a grant for another PC, or for this
//	           PC's old key after a re-key, is refused)
//	session    the session of the Start it answers, lowercase dashed uuid v4 (the product's ONE
//	           shape, plsg/testdata/session-ids.json)
//	link       a positive id; when the Start named a link (the product's ingest sends 0), equal
//	rights     a list in the product's order (screen, input, files, clipboard), screen first and
//	           always present; THIS build takes all four, the clipboard and files only beside input
//	           (both are for the person who has the mouse and keyboard, and both need the input key
//	           the PLSG2 tail carries: the clipboard's tags, the files listing's MAC)
//	           `guest` stands last and only in three lists: "screen,guest", "screen,input,guest" and
//	           "screen,input,files,clipboard,guest" (somebody who came in with a share link): a guest
//	           has files and the clipboard both or neither
//	valid      seconds from the moment the PC issued its nonce, by the PC's monotonic clock
//	           (1..MaxValid); past it the grant is expired
//	nonce      the 32 bytes this PC sent for this start or renew (single use: the caller forgets it)
//	who, team  the notice's words, in StreamNotice::named's closed shape (who never empty)
//	PLSG2      exactly when rights name input; kind as the caller expects; box = this session's
//	           X25519 key; a start carries sbox (64 hex) and sealed (96 hex), a renew neither
//
// Anything else (another version, a missing, extra, reordered or duplicated line, a CR, a value
// of another shape, a message over MaxMessage) is refused before the signature is even read.
package plsg

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

const (
	V1 = "PLSG1"
	V2 = "PLSG2"

	// MaxMessage: the same limit as ingest's. The server's text is ~300
	// bytes (PLSG2 start ~500).
	MaxMessage = 1024
	// MaxValid: the longest validity the PC accepts. StreamGrant::VALID is 360.
	MaxValid = 900
	// NoticeMax: StreamNotice::MAX (characters).
	NoticeMax = 40
	// GuestWord: the last word of a guest's rights. It is no right of its own
	// (grant.Guest).
	GuestWord = "guest"
)

// Order is StreamGrant::message's $order, then its $tail. ONE copy here; plsg_test holds it equal
// to the server's source.
var (
	Order = []string{"tunnel", "key", "session", "link", "rights", "valid", "nonce", "who", "team"}
	Tail  = []string{"kind", "box", "sbox", "sealed"}
	// AllRights: StreamRights::ALL, in its order.
	AllRights = []string{"screen", "input", "files", "clipboard"}
	// Built: what THIS streamer takes from a product grant. "clipboard" is both directions: the
	// technician's text onto this PC's clipboard and this PC's clipboard text back to the technician
	// (the notice names both). "files": list folders and copy files to and from this PC as the
	// signed-in user (every transfer carries its own signature from the same grant key).
	Built = map[string]grant.Rights{"screen": grant.View, "input": grant.Input, "files": grant.Files,
		"clipboard": grant.ClipToPC | grant.ClipFromPC, GuestWord: grant.Guest}
)

// SessionRE: the server's session id shape (testdata/session-ids.json "pattern").
var SessionRE = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z`)

var (
	idRE    = regexp.MustCompile(`\A[1-9][0-9]{0,17}\z`)
	hex64RE = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	hex96RE = regexp.MustCompile(`\A[0-9a-f]{96}\z`)
	validRE = regexp.MustCompile(`\A[1-9][0-9]{0,4}\z`)
)

var (
	ErrShape     = errors.New("plsg: not a grant of the product's shape")
	ErrSignature = grant.ErrBadSignature
	ErrNotThis   = errors.New("plsg: not for this PC, session, nonce or box")
	ErrRights    = grant.ErrRights
	ErrKind      = grant.ErrKind
	ErrExpired   = grant.ErrExpired
	ErrName      = grant.ErrName
	ErrKey       = grant.ErrKey
)

// Grant is a verified (or, from Parse, a merely well-formed) product grant.
type Grant struct {
	Version    string // V1 or V2
	Tunnel     int64
	KeySHA     string
	SessionID  string
	Session    [16]byte
	Link       int64
	RightWords []string
	Rights     grant.Rights
	Valid      time.Duration
	Nonce      [32]byte
	Who, Team  string
	Kind       grant.Kind // V2: as signed; V1: none signed (0)
	Box        [32]byte   // V2
	SBox       [32]byte   // V2 start
	Sealed     [grant.SealedLen]byte
	HasSealed  bool
	Expiry     time.Time // set by Verify: IssuedAt + Valid
}

// Expect: what the PC knows, never read from the grant.
type Expect struct {
	Tunnel   int64
	KeySHA   string // KeySHA(this PC's device public key)
	Session  [16]byte
	Link     int64 // 0 = the Start named none (the product's ingest), any positive link is taken
	Nonce    [32]byte
	Box      [32]byte   // this session's X25519 public key
	Kind     grant.Kind // grant.Start or grant.Renew
	IssuedAt time.Time  // when the PC issued Nonce (carries the monotonic reading)
	Now      time.Time
}

// KeySHA: what the ProxyLink server puts in `key` (sha256 of the 32 public
// key bytes, lowercase hex; ingest's keySHA is the same function).
func KeySHA(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// UUID: the 16 bytes as the product's session id (lowercase, dashed).
func UUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// ParseSessionID: the product's shape only.
func ParseSessionID(s string) ([16]byte, bool) {
	var out [16]byte
	if !SessionRE.MatchString(s) {
		return out, false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// ValidNoticeWord: StreamNotice::named's output shape: letters (any script), combining marks,
// numbers, space and . & - only; no space at either end, no two in a row; at most NoticeMax
// characters; valid UTF-8. empty is allowed only where allowEmpty (team).
func ValidNoticeWord(s string, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > NoticeMax {
		return false
	}
	if s[0] == ' ' || s[len(s)-1] == ' ' || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.Is(unicode.M, r) || unicode.IsNumber(r) || r == ' ' || r == '.' || r == '&' || r == '-') {
			return false
		}
	}
	return true
}

// Split: the message and its signature (the pcctl Grant payload is message || 64-byte signature).
func Split(wire []byte) (msg, sig []byte, ok bool) {
	if len(wire) <= ed25519.SignatureSize || len(wire) > MaxMessage+ed25519.SignatureSize {
		return nil, nil, false
	}
	return wire[:len(wire)-ed25519.SignatureSize], wire[len(wire)-ed25519.SignatureSize:], true
}

// Parse reads a message's lines strictly. It verifies nothing about who signed it.
func Parse(msg []byte) (Grant, error) {
	var g Grant
	if len(msg) == 0 || len(msg) > MaxMessage || !utf8.Valid(msg) || msg[len(msg)-1] != '\n' {
		return g, ErrShape
	}
	lines := strings.Split(string(msg[:len(msg)-1]), "\n")
	if len(lines) < 1 {
		return g, ErrShape
	}
	g.Version = lines[0]
	var keys []string
	switch g.Version {
	case V1:
		keys = Order
	case V2:
		keys = append(append([]string{}, Order...), Tail...)
	default:
		return g, ErrShape
	}
	if len(lines) != 1+len(keys) {
		return g, ErrShape
	}
	f := map[string]string{}
	for i, k := range keys {
		l := lines[1+i]
		v, ok := strings.CutPrefix(l, k+"=")
		if !ok {
			return g, ErrShape
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return g, ErrShape
			}
		}
		f[k] = v
	}
	var err error
	if !idRE.MatchString(f["tunnel"]) || !idRE.MatchString(f["link"]) {
		return g, ErrShape
	}
	if g.Tunnel, err = strconv.ParseInt(f["tunnel"], 10, 64); err != nil {
		return g, ErrShape
	}
	if g.Link, err = strconv.ParseInt(f["link"], 10, 64); err != nil {
		return g, ErrShape
	}
	if !hex64RE.MatchString(f["key"]) || !hex64RE.MatchString(f["nonce"]) {
		return g, ErrShape
	}
	g.KeySHA = f["key"]
	nb, _ := hex.DecodeString(f["nonce"])
	copy(g.Nonce[:], nb)
	var ok bool
	if g.Session, ok = ParseSessionID(f["session"]); !ok {
		return g, ErrShape
	}
	g.SessionID = f["session"]
	if !validRE.MatchString(f["valid"]) {
		return g, ErrShape
	}
	v, _ := strconv.Atoi(f["valid"])
	g.Valid = time.Duration(v) * time.Second
	if g.RightWords, err = parseRights(f["rights"]); err != nil {
		return g, err
	}
	if !ValidNoticeWord(f["who"], false) || !ValidNoticeWord(f["team"], true) {
		return g, ErrName
	}
	g.Who, g.Team = f["who"], f["team"]
	hasInput := contains(g.RightWords, "input")
	if hasInput != (g.Version == V2) {
		return g, ErrShape // StreamGrant: input rights and the PLSG2 tail go together
	}
	if g.Version == V2 {
		switch f["kind"] {
		case "start":
			g.Kind = grant.Start
		case "renew":
			g.Kind = grant.Renew
		default:
			return g, ErrShape
		}
		if !hex64RE.MatchString(f["box"]) {
			return g, ErrShape
		}
		bb, _ := hex.DecodeString(f["box"])
		copy(g.Box[:], bb)
		if g.Kind == grant.Start {
			if !hex64RE.MatchString(f["sbox"]) || !hex96RE.MatchString(f["sealed"]) {
				return g, ErrShape
			}
			sb, _ := hex.DecodeString(f["sbox"])
			sl, _ := hex.DecodeString(f["sealed"])
			copy(g.SBox[:], sb)
			copy(g.Sealed[:], sl)
			g.HasSealed = true
		} else if f["sbox"] != "" || f["sealed"] != "" {
			return g, ErrShape
		}
	}
	return g, nil
}

// parseRights: a list in AllRights' order, no repeat, screen present. Words outside AllRights are
// a shape error; words of AllRights this build does not take, and the clipboard or files without
// input, are ErrRights.
func parseRights(s string) ([]string, error) {
	if s == "" {
		return nil, ErrShape
	}
	// The three lists of a guest, whole: beside only one of files and the clipboard, in
	// another place, twice or alone the word is refused below as one nobody knows.
	switch s {
	case "screen," + GuestWord, "screen,input," + GuestWord, "screen,input,files,clipboard," + GuestWord:
		return strings.Split(s, ","), nil
	}
	words := strings.Split(s, ",")
	at := -1
	for _, w := range words {
		i := index(AllRights, w)
		if i < 0 || i <= at {
			return nil, ErrShape // unknown, repeated or out of order
		}
		at = i
	}
	if words[0] != "screen" {
		return nil, ErrRights
	}
	for _, w := range words {
		if _, ok := Built[w]; !ok {
			return nil, ErrRights
		}
	}
	if (index(words, "clipboard") >= 0 || index(words, "files") >= 0) && index(words, "input") < 0 {
		return nil, ErrRights // the clipboard and files only beside input
	}
	return words, nil
}

func rightsOf(words []string) grant.Rights {
	var r grant.Rights
	for _, w := range words {
		r |= Built[w]
	}
	return r
}

func index(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}

func contains(l []string, s string) bool { return index(l, s) >= 0 }

// Verify: the PC's check of a pcctl Grant payload (message || signature). See the package
// comment for every field. The returned grant's Expiry is e.IssuedAt + Valid.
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
	if g.Tunnel != e.Tunnel || g.KeySHA != e.KeySHA || g.Session != e.Session || g.Nonce != e.Nonce {
		return Grant{}, ErrNotThis
	}
	if e.Link != 0 && g.Link != e.Link {
		return Grant{}, ErrNotThis
	}
	if g.Valid > MaxValid*time.Second {
		return Grant{}, ErrShape
	}
	if g.Version == V2 {
		if g.Box != e.Box {
			return Grant{}, ErrNotThis
		}
		if g.Kind != e.Kind {
			return Grant{}, ErrKind
		}
	}
	g.Rights = rightsOf(g.RightWords)
	if g.Rights&grant.View == 0 {
		return Grant{}, ErrRights
	}
	g.Expiry = e.IssuedAt.Add(g.Valid)
	if e.Now.After(g.Expiry) {
		return Grant{}, ErrExpired
	}
	return g, nil
}

// OpenKey: the session's input key, sealed to this session's box key (StreamInputKey, the same
// seal as package inputkey and grant.OpenKey). Only a PLSG2 START grant carries one.
func OpenKey(g Grant, box *ecdh.PrivateKey) ([]byte, error) {
	if g.Version != V2 || g.Kind != grant.Start || !g.HasSealed || box == nil || !g.Rights.Has(grant.Input) {
		return nil, ErrKey
	}
	return grant.OpenKey(grant.Grant{Session: g.Session, Kind: grant.Start, Rights: g.Rights, ServerBox: g.SBox, Sealed: g.Sealed}, box)
}

// RightsOf reads the rights of a payload WITHOUT verifying it (for logs only; the PC never trusts it).
func RightsOf(wire []byte) (grant.Rights, bool) {
	msg, _, ok := Split(wire)
	if !ok {
		return 0, false
	}
	g, err := Parse(msg)
	if err != nil {
		return 0, false
	}
	return rightsOf(g.RightWords), true
}

// ---- the signing side, for tests only (the ProxyLink server signs in the product) -------------------------

// Fields: what StreamGrant::sign puts in the text.
type Fields struct {
	Tunnel  int64
	KeySHA  string
	Session string
	Link    int64
	Rights  []string
	Valid   int
	Nonce   [32]byte
	Who     string
	Team    string
	// PLSG2 (rights name input)
	Kind   string // "start" or "renew"
	Box    [32]byte
	SBox   *[32]byte
	Sealed []byte
}

// Message: StreamGrant::message for these fields, byte for byte. No shape is checked here: a test
// may build a malformed grant on purpose.
func Message(f Fields) []byte {
	ver := V1
	if contains(f.Rights, "input") {
		ver = V2
	}
	var b strings.Builder
	b.WriteString(ver + "\n")
	w := func(k, v string) { b.WriteString(k + "=" + v + "\n") }
	w("tunnel", strconv.FormatInt(f.Tunnel, 10))
	w("key", f.KeySHA)
	w("session", f.Session)
	w("link", strconv.FormatInt(f.Link, 10))
	w("rights", strings.Join(f.Rights, ","))
	w("valid", strconv.Itoa(f.Valid))
	w("nonce", hex.EncodeToString(f.Nonce[:]))
	w("who", f.Who)
	w("team", f.Team)
	if ver == V2 {
		w("kind", f.Kind)
		w("box", hex.EncodeToString(f.Box[:]))
		sb := ""
		if f.SBox != nil {
			sb = hex.EncodeToString(f.SBox[:])
		}
		w("sbox", sb)
		w("sealed", hex.EncodeToString(f.Sealed))
	}
	return []byte(b.String())
}

// Sign: message || Ed25519 signature, the pcctl Grant payload ingest forwards.
func Sign(priv ed25519.PrivateKey, msg []byte) []byte {
	return append(append([]byte{}, msg...), ed25519.Sign(priv, msg)...)
}
