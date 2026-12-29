// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package pcctl is the PC leg's control connection in shape B: the
// streamer on the PC DIALS OUT to our server and keeps one small connection
// open. Nothing on the PC listens.
//
// WireGuard tells our server which MACHINE sent a packet (a PC's AllowedIPs on
// our side is its /32), never which PROCESS: any program on that PC sends from
// the same address. So the connection proves the
// streamer's own key, held only by SYSTEM, and our server proves its key too:
//
//	enrol (once, at install):
//	  PC  -> "PLS1" 'E' id devPub Nc  HMAC(sha256(token), ...)
//	  srv -> relayPub Ns HMAC(sha256(token), ...) sig_relay
//	  PC  -> sig_device                      (proof the PC holds the private half)
//	  srv commits the key, consumes the token, closes.
//
//	connect (every time):
//	  PC  -> "PLS1" 'C' id Nc Ec              (Ec: a fresh X25519 key)
//	  srv -> Ns Es sig_relay(transcript)      (the PC checks it with the key pinned at enrol)
//	  PC  -> sig_device(transcript)           (the server checks it with the key enrolled)
//	  both: X25519 + HKDF -> one key per direction for the frames below, and a
//	  media secret from which each session's SRTP keys are derived.
//
// Every step has a fixed length and a 3-second limit. Before the device's
// signature has verified, the server parses nothing but those fixed fields.
// After it, every frame is ChaCha20-Poly1305 with a counter per direction: a
// frame that does not authenticate ends the connection.
package pcctl

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	Magic       = "PLS1"
	ModeConnect = 'C'
	ModeEnrol   = 'E'
	// ModeFiles: the FILE connection, a second outbound TCP connection
	// with the same mutual proof, opened by the PC only for a session whose
	// grant names files. Its mode byte is in the transcript, so a files
	// connection can never be taken for a control connection (or the other
	// way round), and its frames have their own closed type list.
	ModeFiles        = 'F'
	MaxDeviceID      = 64
	HandshakeTimeout = 3 * time.Second
	NonceLen         = 32
	TokenLen         = 32
	MaxFrame         = 32 * 1024

	// IdleAlive / IdleDead: an idle connection says something every IdleAlive
	// and is dead after IdleDead of silence. In a session both are short
	// (SessionAlive / SessionDead), so a session ends within seconds of the
	// connection going quiet.
	IdleAlive    = 10 * time.Second
	IdleDead     = 30 * time.Second
	SessionAlive = 1 * time.Second
	SessionDead  = 5 * time.Second
)

// Message types after the handshake.
const (
	TypeAlive   = 'K' // both ways, empty
	TypeStart   = 'S' // relay -> PC: StartLen bytes
	TypeNonce   = 'N' // PC -> relay: session(16) + nonce(32) + the PC's box key for the session (32)
	TypeGrant   = 'G' // relay -> PC: grant.WireLen bytes
	TypeHello   = 'H' // PC -> relay: JSON
	TypeGo      = 'g' // relay -> PC: empty, the relay is ready for media
	TypeRate    = 'R' // relay -> PC: 4 bytes, bits/s the PC should send
	TypeStats   = 'T' // PC -> relay: JSON counters
	TypeStop    = 'X' // either way: why, as text
	TypeRefused = 'E' // PC -> relay: why a start was refused, as text

	// Input. TypeInput carries a browser message as ingest checked it;
	// the PC checks the browser's own MAC again (package input) and applies
	// nothing without it. TypeRelease is the one unauthenticated input word:
	// it can only let go of keys and buttons the session pressed.
	TypeInput      = 'I' // relay -> PC: channel | seq | body | tagPC
	TypeRelease    = 'Z' // relay -> PC: empty: release every key and button now
	TypeRenew      = 'r' // relay -> PC: empty: send a nonce for a renew grant
	TypeAck        = 'A' // PC -> relay: input.Ack entries
	TypeInputState = 'i' // PC -> relay: JSON (desktop, generation, layout, notice)
	TypeClipText   = 'C' // PC -> relay: the PC's clipboard text for one request

	// TypeSeat: one of the messages above for ONE of several people on the
	// picture (seat.go). The server sends it only after a hello with "seats".
	TypeSeat = 'Q'
)

var known = map[byte]bool{TypeAlive: true, TypeStart: true, TypeNonce: true, TypeGrant: true, TypeHello: true,
	TypeGo: true, TypeRate: true, TypeStats: true, TypeStop: true, TypeRefused: true,
	TypeInput: true, TypeRelease: true, TypeRenew: true, TypeAck: true, TypeInputState: true, TypeClipText: true, TypeSeat: true}

// Frame types on a files connection (package xfer names them; the list is
// closed here so a files connection carries nothing else).
var knownFiles = map[byte]bool{'H': true, 'T': true, 'D': true, 'C': true, 'A': true, 'L': true, 'W': true,
	'R': true, 'K': true, 'a': true, 'p': true, 'd': true, 'e': true, 'l': true, 'k': true}

// StopRevoked: the first byte of a SERVER's Stop whose reason is a
// revoke (a terminate, other rights, a renew refused). The PC decides "delete
// an upload's part" from this byte on the control connection alone, never
// from text and never from the order in which the files connection's abort
// arrives. Text never starts with it (StopPayload trims nothing else).
const StopRevoked byte = 0x01

// StopPayload: the server's Stop: [StopRevoked] then the reason as text.
func StopPayload(revoked bool, why string) []byte {
	if revoked {
		return append([]byte{StopRevoked}, why...)
	}
	return []byte(why)
}

// ParseStop: whether a server's Stop is a revoke, and its text.
func ParseStop(p []byte) (revoked bool, why string) {
	if len(p) > 0 && p[0] == StopRevoked {
		return true, string(p[1:])
	}
	return false, string(p)
}

var (
	ErrHandshake = errors.New("pcctl: handshake refused")
	ErrFrame     = errors.New("pcctl: bad frame")
)

const (
	labelRelay      = "pls1 relay"
	labelDevice     = "pls1 device"
	labelEnrolC     = "pls1 enrol device"
	labelEnrolS     = "pls1 enrol relay"
	labelEnrolProof = "pls1 enrol proof"
	labelKeys       = "pls1 keys"
)

// ---- the encrypted connection ---------------------------------------------

// Conn carries the framed, encrypted messages of one control connection.
type Conn struct {
	c      net.Conn
	send   cipher.AEAD
	recv   cipher.AEAD
	sn, rn uint64
	wm     sync.Mutex
	dead   atomic.Int64 // read deadline, ns

	Device      string
	MediaSecret [32]byte // SRTP keys of every session on this connection come from it
	Remote      netip.Addr
	Files       bool // a files connection (ModeFiles)

	// paceSlice, paceWait: when set (the relay's files
	// connection), every frame is written in slices of at most paceSlice
	// bytes, and paceWait(n) is called before each: a 16 KiB upload frame
	// enters the site's queue at the paced rate instead of all at once, so
	// a key behind it waits for a slice, not the frame. Unset: one write
	// per frame, as before (the PC's side never sets it).
	paceSlice int
	paceWait  func(n int)
}

// SetWritePace: see paceSlice. slice <= 0 or wait == nil switches it off.
func (c *Conn) SetWritePace(slice int, wait func(n int)) {
	c.wm.Lock()
	defer c.wm.Unlock()
	if slice <= 0 || wait == nil {
		c.paceSlice, c.paceWait = 0, nil
		return
	}
	c.paceSlice, c.paceWait = slice, wait
}

func (c *Conn) knows(typ byte) bool {
	if c.Files {
		return knownFiles[typ]
	}
	return known[typ]
}

func (c *Conn) Close() error                 { return c.c.Close() }
func (c *Conn) SetDeadAfter(d time.Duration) { c.dead.Store(int64(d)) }

func nonce12(n uint64) []byte {
	var b [12]byte
	binary.BigEndian.PutUint64(b[4:], n)
	return b[:]
}

// Write sends one message. Safe from several goroutines.
func (c *Conn) Write(typ byte, payload []byte) error {
	if len(payload) > MaxFrame-1 || !c.knows(typ) {
		return fmt.Errorf("%w: type %q, %d bytes to write", ErrFrame, typ, len(payload))
	}
	c.wm.Lock()
	defer c.wm.Unlock()
	pt := append([]byte{typ}, payload...)
	ct := c.send.Seal(nil, nonce12(c.sn), pt, nil)
	c.sn++
	out := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(out, uint16(len(ct)))
	out = append(out, ct...)
	_ = c.c.SetWriteDeadline(time.Now().Add(SessionDead))
	if c.paceWait == nil {
		_, err := c.c.Write(out)
		return err
	}
	for off := 0; off < len(out); {
		end := min(off+c.paceSlice, len(out))
		c.paceWait(end - off)
		if _, err := c.c.Write(out[off:end]); err != nil {
			return err
		}
		off = end
	}
	return nil
}

// Read returns the next message. A frame that does not authenticate, is too
// long or of an unknown type ends the connection (the caller closes it).
func (c *Conn) Read() (byte, []byte, error) {
	d := time.Duration(c.dead.Load())
	if d <= 0 {
		d = IdleDead
	}
	_ = c.c.SetReadDeadline(time.Now().Add(d))
	var h [2]byte
	if _, err := io.ReadFull(c.c, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < chacha20poly1305.Overhead+1 || n > MaxFrame+chacha20poly1305.Overhead {
		return 0, nil, fmt.Errorf("%w: %d bytes announced", ErrFrame, n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(c.c, ct); err != nil {
		return 0, nil, err
	}
	pt, err := c.recv.Open(nil, nonce12(c.rn), ct, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: does not authenticate", ErrFrame)
	}
	c.rn++
	if !c.knows(pt[0]) {
		return 0, nil, fmt.Errorf("%w: type 0x%02x", ErrFrame, pt[0])
	}
	return pt[0], pt[1:], nil
}

// ---- helpers ----------------------------------------------------------------

func transcript(mode byte, device string, parts ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(Magic))
	h.Write([]byte{mode, byte(len(device))})
	h.Write([]byte(device))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func signed(label string, th []byte) []byte { return append([]byte(label), th...) }

func tokenKey(token []byte) []byte { k := sha256.Sum256(token); return k[:] }

// TokenHash is what the server keeps of an enrol token (and the HMAC key).
func TokenHash(token []byte) [32]byte { return sha256.Sum256(token) }

func mac(key []byte, label string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > MaxDeviceID {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	return true
}

func keys(shared, th []byte, server bool) (*Conn, error) {
	r := hkdf.New(sha256.New, shared, th, []byte(labelKeys))
	var c2s, s2c [32]byte
	var media [32]byte
	for _, b := range [][]byte{c2s[:], s2c[:], media[:]} {
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
	}
	a, err := chacha20poly1305.New(c2s[:])
	if err != nil {
		return nil, err
	}
	b, err := chacha20poly1305.New(s2c[:])
	if err != nil {
		return nil, err
	}
	c := &Conn{MediaSecret: media}
	if server {
		c.recv, c.send = a, b
	} else {
		c.send, c.recv = a, b
	}
	return c, nil
}

func ipOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// ---- the PC's side ----------------------------------------------------------

// Connect runs the PC's side of the connect handshake on c.
func Connect(c net.Conn, device string, priv ed25519.PrivateKey, relayPub ed25519.PublicKey) (*Conn, error) {
	return connect(c, ModeConnect, device, priv, relayPub)
}

// ConnectFiles runs the same handshake for a files connection.
func ConnectFiles(c net.Conn, device string, priv ed25519.PrivateKey, relayPub ed25519.PublicKey) (*Conn, error) {
	return connect(c, ModeFiles, device, priv, relayPub)
}

func connect(c net.Conn, mode byte, device string, priv ed25519.PrivateKey, relayPub ed25519.PublicKey) (*Conn, error) {
	if !validID(device) || len(priv) != ed25519.PrivateKeySize || len(relayPub) != ed25519.PublicKeySize {
		return nil, errors.New("pcctl: device id, device key and the pinned relay key are required")
	}
	_ = c.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer c.SetDeadline(time.Time{})
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nc := make([]byte, NonceLen)
	if _, err := rand.Read(nc); err != nil {
		return nil, err
	}
	ec := eph.PublicKey().Bytes()
	first := append([]byte(Magic), mode, byte(len(device)))
	first = append(first, device...)
	first = append(first, nc...)
	first = append(first, ec...)
	if _, err := c.Write(first); err != nil {
		return nil, err
	}
	var rep [NonceLen + 32 + ed25519.SignatureSize]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return nil, fmt.Errorf("%w: the server sent no answer (%v)", ErrHandshake, err)
	}
	ns, es, sig := rep[:NonceLen], rep[NonceLen:NonceLen+32], rep[NonceLen+32:]
	th := transcript(mode, device, nc, ec, ns, es)
	if !ed25519.Verify(relayPub, signed(labelRelay, th), sig) {
		return nil, fmt.Errorf("%w: the server's key is not the one pinned at enrol", ErrHandshake)
	}
	if _, err := c.Write(ed25519.Sign(priv, signed(labelDevice, th))); err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(es)
	if err != nil {
		return nil, ErrHandshake
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return nil, ErrHandshake
	}
	cc, err := keys(shared, th, false)
	if err != nil {
		return nil, err
	}
	cc.c, cc.Device, cc.Remote, cc.Files = c, device, ipOf(c.RemoteAddr()), mode == ModeFiles
	// The server's first frame confirms it accepted us (and that the keys agree).
	cc.SetDeadAfter(HandshakeTimeout)
	if typ, _, err := cc.Read(); err != nil || typ != TypeAlive {
		return nil, fmt.Errorf("%w: no confirmation (%v)", ErrHandshake, err)
	}
	cc.SetDeadAfter(IdleDead)
	return cc, nil
}

// Enrol runs the PC's side of enrolment and returns the server's key to pin.
func Enrol(c net.Conn, device string, priv ed25519.PrivateKey, token []byte) (ed25519.PublicKey, error) {
	if !validID(device) || len(priv) != ed25519.PrivateKeySize || len(token) != TokenLen {
		return nil, errors.New("pcctl: device id, device key and a 32-byte token are required")
	}
	_ = c.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer c.SetDeadline(time.Time{})
	pub := priv.Public().(ed25519.PublicKey)
	nc := make([]byte, NonceLen)
	if _, err := rand.Read(nc); err != nil {
		return nil, err
	}
	k := tokenKey(token)
	first := append([]byte(Magic), ModeEnrol, byte(len(device)))
	first = append(first, device...)
	first = append(first, pub...)
	first = append(first, nc...)
	first = append(first, mac(k, labelEnrolC, []byte(device), pub, nc)...)
	if _, err := c.Write(first); err != nil {
		return nil, err
	}
	var rep [ed25519.PublicKeySize + NonceLen + 32 + ed25519.SignatureSize]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return nil, fmt.Errorf("%w: enrolment refused (%v)", ErrHandshake, err)
	}
	rp, ns, m2, sig := rep[:32], rep[32:64], rep[64:96], rep[96:]
	if !hmac.Equal(m2, mac(k, labelEnrolS, []byte(device), pub, nc, rp, ns)) {
		return nil, fmt.Errorf("%w: the server does not know our token", ErrHandshake)
	}
	th := transcript(ModeEnrol, device, pub, nc, rp, ns)
	if !ed25519.Verify(ed25519.PublicKey(rp), signed(labelEnrolS, th), sig) {
		return nil, fmt.Errorf("%w: the server's signature does not verify", ErrHandshake)
	}
	if _, err := c.Write(ed25519.Sign(priv, signed(labelEnrolProof, th))); err != nil {
		return nil, err
	}
	// one byte: 1 = committed
	var ok [1]byte
	if _, err := io.ReadFull(c, ok[:]); err != nil || ok[0] != 1 {
		return nil, fmt.Errorf("%w: not committed", ErrHandshake)
	}
	return append(ed25519.PublicKey(nil), rp...), nil
}

// ---- the server's side ------------------------------------------------------

// Registry is what the server knows of PCs. Every answer is for ONE source
// address: a key enrolled for a device is accepted only from that device's
// own VPN address.
type Registry interface {
	Key(device string, from netip.Addr) (ed25519.PublicKey, bool)
	PendingToken(device string, from netip.Addr) ([32]byte, bool)
	// Commit stores the key and consumes the token. It refuses a device that
	// already has a key (enrolled once: a reset is a person's act).
	Commit(device string, from netip.Addr, pub ed25519.PublicKey) error
}

// Accepted is the result of one handshake on the server.
type Accepted struct {
	Conn     *Conn  // nil after an enrolment (the PC connects again)
	Enrolled string // device id when this was an enrolment
	Files    bool   // a files connection: never a control connection
}

// Accept runs the server's side. On any failure it returns an error and the
// caller closes c with nothing more sent.
func Accept(c net.Conn, relay ed25519.PrivateKey, reg Registry) (Accepted, error) {
	from := ipOf(c.RemoteAddr())
	_ = c.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer c.SetDeadline(time.Time{})
	var h [6]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return Accepted{}, err
	}
	if !bytes.Equal(h[:4], []byte(Magic)) || int(h[5]) == 0 || int(h[5]) > MaxDeviceID {
		return Accepted{}, ErrHandshake
	}
	idb := make([]byte, h[5])
	if _, err := io.ReadFull(c, idb); err != nil {
		return Accepted{}, err
	}
	device := string(idb)
	if !validID(device) {
		return Accepted{}, ErrHandshake
	}
	switch h[4] {
	case ModeConnect, ModeFiles:
		return acceptConnect(c, h[4], from, device, relay, reg)
	case ModeEnrol:
		return acceptEnrol(c, from, device, relay, reg)
	}
	return Accepted{}, ErrHandshake
}

func acceptConnect(c net.Conn, mode byte, from netip.Addr, device string, relay ed25519.PrivateKey, reg Registry) (Accepted, error) {
	var rest [NonceLen + 32]byte
	if _, err := io.ReadFull(c, rest[:]); err != nil {
		return Accepted{}, err
	}
	pub, ok := reg.Key(device, from)
	if !ok {
		return Accepted{}, fmt.Errorf("%w: no key enrolled for %q from %s", ErrHandshake, device, from)
	}
	nc, ec := rest[:NonceLen], rest[NonceLen:]
	peer, err := ecdh.X25519().NewPublicKey(ec)
	if err != nil {
		return Accepted{}, ErrHandshake
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Accepted{}, err
	}
	ns := make([]byte, NonceLen)
	if _, err := rand.Read(ns); err != nil {
		return Accepted{}, err
	}
	es := eph.PublicKey().Bytes()
	th := transcript(mode, device, nc, ec, ns, es)
	out := append(append(append([]byte{}, ns...), es...), ed25519.Sign(relay, signed(labelRelay, th))...)
	if _, err := c.Write(out); err != nil {
		return Accepted{}, err
	}
	var sig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(c, sig[:]); err != nil {
		return Accepted{}, err
	}
	if !ed25519.Verify(pub, signed(labelDevice, th), sig[:]) {
		return Accepted{}, fmt.Errorf("%w: device signature does not verify", ErrHandshake)
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return Accepted{}, ErrHandshake
	}
	cc, err := keys(shared, th, true)
	if err != nil {
		return Accepted{}, err
	}
	cc.c, cc.Device, cc.Remote, cc.Files = c, device, from, mode == ModeFiles
	if err := cc.Write(TypeAlive, nil); err != nil { // confirmation
		return Accepted{}, err
	}
	cc.SetDeadAfter(IdleDead)
	return Accepted{Conn: cc, Files: mode == ModeFiles}, nil
}

func acceptEnrol(c net.Conn, from netip.Addr, device string, relay ed25519.PrivateKey, reg Registry) (Accepted, error) {
	var rest [32 + NonceLen + 32]byte
	if _, err := io.ReadFull(c, rest[:]); err != nil {
		return Accepted{}, err
	}
	pub, nc, m1 := rest[:32], rest[32:64], rest[64:]
	th0, ok := reg.PendingToken(device, from)
	if !ok {
		return Accepted{}, fmt.Errorf("%w: no enrolment pending for %q from %s", ErrHandshake, device, from)
	}
	k := th0[:]
	if !hmac.Equal(m1, mac(k, labelEnrolC, []byte(device), pub, nc)) {
		return Accepted{}, fmt.Errorf("%w: wrong enrol token", ErrHandshake)
	}
	ns := make([]byte, NonceLen)
	if _, err := rand.Read(ns); err != nil {
		return Accepted{}, err
	}
	rp := relay.Public().(ed25519.PublicKey)
	th := transcript(ModeEnrol, device, pub, nc, rp, ns)
	out := append(append(append([]byte{}, rp...), ns...), mac(k, labelEnrolS, []byte(device), pub, nc, rp, ns)...)
	out = append(out, ed25519.Sign(relay, signed(labelEnrolS, th))...)
	if _, err := c.Write(out); err != nil {
		return Accepted{}, err
	}
	var sig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(c, sig[:]); err != nil {
		return Accepted{}, err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), signed(labelEnrolProof, th), sig[:]) {
		return Accepted{}, fmt.Errorf("%w: the PC does not hold the key it sent", ErrHandshake)
	}
	if err := reg.Commit(device, from, append(ed25519.PublicKey(nil), pub...)); err != nil {
		return Accepted{}, err
	}
	_, _ = c.Write([]byte{1})
	return Accepted{Enrolled: device}, nil
}
