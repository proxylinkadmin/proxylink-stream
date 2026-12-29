// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package grant is the per-session permission the STREAMER verifies before it
// captures anything, shape B, version 3
// (with input rights).
//
// The server asks for a session; the PC answers with 32 fresh random bytes
// AND a fresh X25519 public key of its own for this session; the authorise
// step (the ProxyLink server in the product; a key file on the command line here) signs,
// with a key the relay daemon does NOT hold:
//
//	label, the device id, the PC's X25519 key, the session id, the link id,
//	the rights, an expiry (unix seconds), the kind (start or renew), the
//	technician's name (what the notice on the PC says), the authorise step's
//	X25519 key and the INPUT KEY sealed to the PC's X25519 key, the PC's 32
//	bytes.
//
// The input key: 32 random bytes made by
// the authorise step for ONE session. The browser gets it from the app host
// (never through the edge); the PC gets it here, sealed to a key only the PC
// holds, so neither the edge nor ingest can read it. Every input message the
// browser sends carries a MAC under it and the PC applies nothing whose MAC
// does not verify (package input). Ingest gets a key DERIVED from it
// (input.IngestKey), which lets it check the browser's second, shorter MAC and
// cannot be turned back into the input key: ingest can drop or delay input,
// never make it.
//
// The rights are bits. View must be set. A bit this package does not know is
// refused. What a build does with Input or the clipboard bits is that build's
// business: the view-only build has no input code and ignores them.
//
// The PC holds only the public key. A grant is good for one nonce of one
// device, for one session of one link: a recorded grant opens nothing (the
// next start has a new nonce and a new X25519 key), a grant for another link
// or session does not match the start it answers, and a signature by any other
// key fails. A grant whose PC key was swapped on the way (by ingest, which
// relays the nonce message) does not verify, so the swap costs the session and
// never the input key.
//
// The expiry is checked against the PC's clock with SKEW of slack either way.
// A RENEW grant (kind 2) carries no name and no key: it only moves the expiry
// of the running session; rights other than the start's end it (RenewKeeps).
package grant

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	NonceLen   = 32
	SessionLen = 16
	BoxLen     = 32 // X25519 public key
	KeyLen     = 32 // the input key
	SealedLen  = KeyLen + chacha20poly1305.Overhead
	NameRunes  = 40
	NameBytes  = 120 // 40 runes of at most 3 bytes (Greek is 2)

	// WireLen is fixed: session, link, rights, expiry, kind, name length,
	// name (padded), server box key, sealed key, signature.
	WireLen = SessionLen + 8 + 1 + 8 + 1 + 1 + NameBytes + BoxLen + SealedLen + ed25519.SignatureSize // 299

	label     = "proxylink-stream-grant-v3\x00"
	sealLabel = "proxylink-stream-input-key-seal-v1"
)

// Rights are bits.
type Rights byte

const (
	View       Rights = 1
	Input      Rights = 2 // mouse, keyboard, typed text, Ctrl+Alt+Del
	ClipToPC   Rights = 4 // the technician's text to the PC's clipboard
	ClipFromPC Rights = 8 // the PC's clipboard text to the technician
	// Files: list folders and copy files to and from the PC, written and
	// read by a helper with the console user's own token (package xfer). Every
	// transfer still needs its own signature from the authorise step.
	Files Rights = 16
	// Guest takes away and never gives: whoever carries it came in with a share
	// link (package plsg, the word `guest`). It is not known to the binary grant.
	Guest Rights = 32
	known        = View | Input | ClipToPC | ClipFromPC | Files
)

// NeedsKey: rights under which the browser sends authenticated messages.
func (r Rights) NeedsKey() bool { return r&(Input|ClipToPC|ClipFromPC|Files) != 0 }

func (r Rights) Has(x Rights) bool { return r&x == x }

// FilesWithoutInput is a product switch: may a
// session have files without input? Off (the default, the stricter answer):
// a grant that names files but not input gives NO files,
// at every gate that asks (the authorise stand-in, the relay, the worker, the
// service, the notice). Turning it on must weigh that even with input off, a file
// the technician puts on the PC runs when the user opens it.
var FilesWithoutInput = false

// FilesUsable: the files right as every gate reads it.
func (r Rights) FilesUsable() bool {
	return r.Has(Files) && (FilesWithoutInput || r.Has(Input))
}

func (r Rights) String() string {
	var p []string
	for _, x := range []struct {
		b Rights
		n string
	}{{View, "view"}, {Input, "input"}, {ClipToPC, "clipboard-to-pc"}, {ClipFromPC, "clipboard-from-pc"}, {Files, "files"}, {Guest, "guest"}} {
		if r&x.b != 0 {
			p = append(p, x.n)
		}
	}
	return strings.Join(p, "+")
}

type Kind byte

const (
	Start Kind = 1
	Renew Kind = 2
)

type Grant struct {
	Session [SessionLen]byte
	Link    uint64
	Rights  Rights
	Expiry  int64 // unix seconds
	Kind    Kind
	// Name: the technician, as the notice on the PC says it (ValidName).
	// Empty on a renew.
	Name string
	// ServerBox and Sealed: the input key, sealed to the PC's box key. Zero
	// when the rights need no key and on a renew.
	ServerBox [BoxLen]byte
	Sealed    [SealedLen]byte
}

var (
	ErrBadSignature = errors.New("grant: signature does not verify")
	ErrRights       = errors.New("grant: rights not accepted")
	ErrExpired      = errors.New("grant: expired (or the PC's clock is wrong)")
	ErrNotThis      = errors.New("grant: not for this session and link")
	ErrName         = errors.New("grant: the technician's name is not one the notice may show")
	ErrKey          = errors.New("grant: the input key does not open")
	ErrKind         = errors.New("grant: wrong kind")
)

// ValidName: what the PC agrees to show in its notice. Letters of any script
// (Greek too), digits, space and . - & ' only; 1 to 40 characters; no space
// at either end, no two in a row. Never a control or format character (no
// direction marks: the notice must say what it says).
func ValidName(s string) bool {
	if s == "" || !utf8.ValidString(s) || len(s) > NameBytes || utf8.RuneCountInString(s) > NameRunes {
		return false
	}
	if s[0] == ' ' || s[len(s)-1] == ' ' || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '.' || r == '-' || r == '&' || r == '\'') {
			return false
		}
	}
	return true
}

func message(nonce []byte, device string, pcBox [BoxLen]byte, g Grant) []byte {
	m := make([]byte, 0, 512)
	m = append(m, label...)
	m = append(m, byte(len(device)>>8), byte(len(device)))
	m = append(m, device...)
	m = append(m, pcBox[:]...)
	m = append(m, g.Session[:]...)
	m = binary.BigEndian.AppendUint64(m, g.Link)
	m = append(m, byte(g.Rights))
	m = binary.BigEndian.AppendUint64(m, uint64(g.Expiry))
	m = append(m, byte(g.Kind), byte(len(g.Name)))
	m = append(m, g.Name...)
	m = append(m, g.ServerBox[:]...)
	m = append(m, g.Sealed[:]...)
	m = append(m, nonce...)
	return m
}

func NewNonce() ([NonceLen]byte, error) {
	var n [NonceLen]byte
	_, err := rand.Read(n[:])
	return n, err
}

// NewBox: the PC's X25519 key pair for ONE session.
func NewBox() (*ecdh.PrivateKey, [BoxLen]byte, error) {
	var pub [BoxLen]byte
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, pub, err
	}
	copy(pub[:], k.PublicKey().Bytes())
	return k, pub, nil
}

func wrapKey(shared []byte, session [SessionLen]byte, serverBox, pcBox []byte) ([]byte, error) {
	info := append(append([]byte(sealLabel), serverBox...), pcBox...)
	r := hkdf.New(sha256.New, shared, session[:], info)
	k := make([]byte, chacha20poly1305.KeySize)
	_, err := io.ReadFull(r, k)
	return k, err
}

// Issue is the authorise step's side. For a start whose rights need a key it
// makes a fresh input key, seals it to pcBox and returns it (the caller hands
// it to the browser through the app host and NEVER to ingest or the edge).
func Issue(priv ed25519.PrivateKey, nonce [NonceLen]byte, device string, pcBox [BoxLen]byte, g Grant) (w [WireLen]byte, inputKey []byte, err error) {
	if len(device) == 0 || len(device) > 64 {
		return w, nil, errors.New("grant: device id must be 1..64 bytes")
	}
	if g.Rights&^known != 0 || g.Rights&View == 0 {
		return w, nil, ErrRights
	}
	switch g.Kind {
	case Start:
		if !ValidName(g.Name) {
			return w, nil, ErrName
		}
		g.ServerBox, g.Sealed = [BoxLen]byte{}, [SealedLen]byte{}
		if g.Rights.NeedsKey() {
			inputKey = make([]byte, KeyLen)
			if _, err = rand.Read(inputKey); err != nil {
				return w, nil, err
			}
			eph, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return w, nil, err
			}
			peer, err := ecdh.X25519().NewPublicKey(pcBox[:])
			if err != nil {
				return w, nil, err
			}
			shared, err := eph.ECDH(peer)
			if err != nil {
				return w, nil, err
			}
			copy(g.ServerBox[:], eph.PublicKey().Bytes())
			wk, err := wrapKey(shared, g.Session, g.ServerBox[:], pcBox[:])
			if err != nil {
				return w, nil, err
			}
			a, _ := chacha20poly1305.New(wk)
			copy(g.Sealed[:], a.Seal(nil, make([]byte, chacha20poly1305.NonceSize), inputKey, g.Session[:]))
		}
	case Renew:
		if g.Name != "" {
			return w, nil, ErrKind
		}
		g.ServerBox, g.Sealed = [BoxLen]byte{}, [SealedLen]byte{}
	default:
		return w, nil, ErrKind
	}
	o := 0
	o += copy(w[o:], g.Session[:])
	binary.BigEndian.PutUint64(w[o:], g.Link)
	o += 8
	w[o] = byte(g.Rights)
	o++
	binary.BigEndian.PutUint64(w[o:], uint64(g.Expiry))
	o += 8
	w[o], w[o+1] = byte(g.Kind), byte(len(g.Name))
	o += 2
	copy(w[o:], g.Name)
	o += NameBytes
	o += copy(w[o:], g.ServerBox[:])
	o += copy(w[o:], g.Sealed[:])
	copy(w[o:], ed25519.Sign(priv, message(nonce[:], device, pcBox, g)))
	return w, inputKey, nil
}

func parse(wire []byte) (Grant, []byte, bool) {
	var g Grant
	if len(wire) != WireLen {
		return g, nil, false
	}
	o := copy(g.Session[:], wire)
	g.Link = binary.BigEndian.Uint64(wire[o:])
	o += 8
	g.Rights = Rights(wire[o])
	o++
	g.Expiry = int64(binary.BigEndian.Uint64(wire[o:]))
	o += 8
	g.Kind, o = Kind(wire[o]), o+1
	nl := int(wire[o])
	o++
	if nl > NameBytes {
		return g, nil, false
	}
	g.Name = string(wire[o : o+nl])
	for _, b := range wire[o+nl : o+NameBytes] {
		if b != 0 { // padding is zero: one wire form per grant
			return g, nil, false
		}
	}
	o += NameBytes
	o += copy(g.ServerBox[:], wire[o:])
	o += copy(g.Sealed[:], wire[o:])
	return g, wire[o:], true
}

// Verify is the PC's side: the grant must be signed by pub over THIS nonce,
// device and box key, name the session and link of the start it answers, be
// of the kind wanted, carry View and no unknown right, and not be expired by
// the PC's clock (with skew of slack).
func Verify(pub ed25519.PublicKey, nonce [NonceLen]byte, device string, pcBox [BoxLen]byte, wire []byte,
	want Kind, wantSession [SessionLen]byte, wantLink uint64, now time.Time, skew time.Duration) (Grant, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Grant{}, ErrBadSignature
	}
	g, sig, ok := parse(wire)
	if !ok || !ed25519.Verify(pub, message(nonce[:], device, pcBox, g), sig) {
		return Grant{}, ErrBadSignature
	}
	if g.Session != wantSession || g.Link != wantLink {
		return Grant{}, ErrNotThis
	}
	if g.Kind != want {
		return Grant{}, ErrKind
	}
	if g.Rights&^known != 0 || g.Rights&View == 0 {
		return Grant{}, ErrRights
	}
	if g.Kind == Start && !ValidName(g.Name) {
		return Grant{}, ErrName
	}
	if g.Kind == Renew && (g.Name != "" || g.ServerBox != [BoxLen]byte{}) {
		return Grant{}, ErrKind
	}
	if now.Add(-skew).Unix() > g.Expiry {
		return Grant{}, ErrExpired
	}
	return g, nil
}

// OpenKey: the PC's side of the input key. Only a start grant whose rights
// need a key carries one.
func OpenKey(g Grant, pcPriv *ecdh.PrivateKey) ([]byte, error) {
	if g.Kind != Start || !g.Rights.NeedsKey() || pcPriv == nil {
		return nil, ErrKey
	}
	peer, err := ecdh.X25519().NewPublicKey(g.ServerBox[:])
	if err != nil {
		return nil, ErrKey
	}
	shared, err := pcPriv.ECDH(peer)
	if err != nil {
		return nil, ErrKey
	}
	wk, err := wrapKey(shared, g.Session, g.ServerBox[:], pcPriv.PublicKey().Bytes())
	if err != nil {
		return nil, ErrKey
	}
	a, _ := chacha20poly1305.New(wk)
	k, err := a.Open(nil, make([]byte, chacha20poly1305.NonceSize), g.Sealed[:], g.Session[:])
	if err != nil || len(k) != KeyLen {
		return nil, ErrKey
	}
	return k, nil
}

// RightsChangedWord starts the reason of every session that ended because a
// renew named other rights. The relay tells the page
// this word; the page then connects again and gets a start grant with the
// rights as they are now.
const RightsChangedWord = "rights_changed"

// ErrRightsChanged: a renew grant named rights other than the start grant's.
var ErrRightsChanged = errors.New(RightsChangedWord + ": a renew named other rights than the session started with; the session ends")

// RenewKeeps is THE rule for a renew (the stricter of the two
// options): a renew moves the expiry and nothing else. Rights that
// differ in ANY bit, fewer or more, end the session: at ingest, at the PC's
// worker and at the service, each on its own check. A live session is never
// narrowed or widened (the design rule: "a change of rights ends
// the session; it never downgrades a live one").
func RenewKeeps(start, renew Rights) error {
	if start != renew {
		return fmt.Errorf("%w (started %s, renew %s)", ErrRightsChanged, start, renew)
	}
	return nil
}

// RightsOf reads the rights a grant's wire form names WITHOUT verifying it.
// Only for ingest, which got the grant from the authorise step (the ProxyLink server) and
// must not forward a renew whose rights differ; the PC never trusts this.
func RightsOf(wire []byte) (Rights, bool) {
	g, _, ok := parse(wire)
	return g.Rights, ok
}

// --- key files (tests and the older relay protocol only) ---------------------

func WriteKeyPair(privPath, pubPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644)
}

func ParseHex(s string, n int) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != n {
		return nil, fmt.Errorf("not %d bytes of hex", n)
	}
	return raw, nil
}

func readHex(path string, n int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := ParseHex(string(b), n)
	if err != nil {
		return nil, fmt.Errorf("grant: %s: %w", path, err)
	}
	return raw, nil
}

func ReadPrivate(path string) (ed25519.PrivateKey, error) {
	seed, err := readHex(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func ReadPublic(path string) (ed25519.PublicKey, error) {
	raw, err := readHex(path, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}
