// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxConfig: config.json is never larger.
const MaxConfig = 4096

// Config is config.json, checked. The tool writes it once, as a new file, into the locked folder.
type Config struct {
	Support     int64
	Ingest      netip.AddrPort
	RelayPublic [ed25519.PublicKeySize]byte
	GrantPublic [ed25519.PublicKeySize]byte
	Tool        ToolID
	Session     uint32 // the Windows session it is pinned to
	Expires     time.Duration
	StartToken  [16]byte
	Lang        string // "el", else English
	GoesOn      bool   // the box said that the session goes on with whoever has the screen
	Files       bool   // the person was asked for files too, and our server knows it
	FilesWide   bool   // files_wide: files of every folder and kind, with the person's full rights, and while the PC is locked
	Clipboard   bool   // the same for copy and paste of text
}

// ToolID is the process that started us, as the config names it.
type ToolID struct {
	PID     uint32
	Image   string // as Windows names the image of a running process (QueryFullProcessImageName)
	Created uint64 // its creation time, a FILETIME number
}

// NoSession: Windows' "no session has the console".
const NoSession = 0xFFFFFFFF

var (
	configKeys = []string{"v", "support", "ingest", "relay_public", "grant_public", "version", "tool", "windows_session",
		"expires_in_ms", "start_token", "lang", "goes_on", "files", "clipboard"}
	mayKeys  = []string{"files_wide"} // only a tool whose server said it writes it, and only as true
	toolKeys = []string{"pid", "image", "created"}

	idRE   = regexp.MustCompile(`\A[1-9][0-9]{0,17}\z`)
	uintRE = regexp.MustCompile(`\A(0|[1-9][0-9]{0,19})\z`)
	langRE = regexp.MustCompile(`\A[a-z]{2}\z`)
)

// ParseConfig takes exactly the config of the contract: every key once, no other key, each value in
// its shape, version the version of THIS build. Anything else is an error and the service ends
// "refused". encoding/json alone would take a repeated key, another case and a missing key.
func ParseConfig(raw []byte, version string) (Config, error) {
	var c Config
	if len(raw) > MaxConfig {
		return c, errors.New("config: larger than 4096 bytes")
	}
	m, err := object(raw, configKeys, mayKeys...)
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	t, err := object(m["tool"], toolKeys)
	if err != nil {
		return c, fmt.Errorf("config: tool: %w", err)
	}
	if string(m["v"]) != "1" {
		return c, errors.New("config: v is not 1")
	}
	if !idRE.Match(m["support"]) {
		return c, errors.New("config: support is not an id")
	}
	c.Support, _ = strconv.ParseInt(string(m["support"]), 10, 64) // 18 digits always fit

	s, err := text(m["ingest"])
	if err == nil {
		c.Ingest, err = netip.ParseAddrPort(s)
	}
	if err != nil || c.Ingest.String() != s || !c.Ingest.Addr().Is4() || !c.Ingest.Addr().IsPrivate() || c.Ingest.Port() == 0 {
		return c, errors.New("config: ingest is not an address inside the tunnel")
	}
	for _, k := range []struct {
		name string
		to   []byte
	}{{"relay_public", c.RelayPublic[:]}, {"grant_public", c.GrantPublic[:]}, {"start_token", c.StartToken[:]}} {
		if err := unhex(m[k.name], k.to); err != nil {
			return c, fmt.Errorf("config: %s: %w", k.name, err)
		}
	}
	if s, err = text(m["version"]); err != nil || s != version || !VersionRE.MatchString(s) {
		return c, errors.New("config: another version than this program's")
	}
	if c.Tool, err = tool(t); err != nil {
		return c, err
	}
	n, err := number(m["windows_session"], 32)
	if err != nil || n == 0 || n == NoSession {
		return c, errors.New("config: windows_session is not a person's session")
	}
	c.Session = uint32(n)
	n, err = number(m["expires_in_ms"], 32)
	if c.Expires = time.Duration(n) * time.Millisecond; err != nil || c.Expires <= 0 || c.Expires > MaxBudget {
		return c, errors.New("config: expires_in_ms is outside 0 to 480 minutes")
	}
	if c.Lang, err = text(m["lang"]); err != nil || !langRE.MatchString(c.Lang) {
		return c, errors.New("config: lang is not two letters")
	}
	if c.GoesOn, err = yesNo(m["goes_on"]); err != nil {
		return c, errors.New("config: goes_on is not true or false")
	}
	if c.Files, err = yesNo(m["files"]); err != nil {
		return c, errors.New("config: files is not true or false")
	}
	if raw, ok := m["files_wide"]; ok {
		if string(raw) != "true" || !c.Files {
			return c, errors.New("config: files_wide is not true, or without files")
		}
		c.FilesWide = true
	}
	if c.Clipboard, err = yesNo(m["clipboard"]); err != nil {
		return c, errors.New("config: clipboard is not true or false")
	}
	return c, nil
}

func yesNo(raw json.RawMessage) (bool, error) {
	switch string(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errors.New("not true or false")
}

func tool(t map[string]json.RawMessage) (ToolID, error) {
	pid, err := number(t["pid"], 32)
	if err != nil || pid == 0 {
		return ToolID{}, errors.New("config: tool: pid")
	}
	image, err := text(t["image"])
	if err != nil || len(image) < 4 || image[1:3] != `:\` || strings.ContainsFunc(image, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ToolID{}, errors.New("config: tool: image is not a full path")
	}
	created, err := number(t["created"], 64)
	if err != nil || created == 0 {
		return ToolID{}, errors.New("config: tool: created")
	}
	return ToolID{PID: uint32(pid), Image: image, Created: created}, nil
}

// object: raw is one JSON object with exactly these keys, each once, and nothing after it.
func object(raw []byte, keys []string, may ...string) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	known := map[string]bool{}
	for _, k := range keys {
		known[k] = true
	}
	for _, k := range may {
		known[k] = true
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		tok, err := d.Token()
		k, ok := tok.(string)
		if err != nil || !ok {
			return nil, errors.New("not an object")
		}
		if _, twice := m[k]; twice || !known[k] {
			return nil, errors.New("a key that is not known, or a key twice")
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, errors.New("a value that cannot be read")
		}
		m[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, errors.New("not closed")
	}
	if len(bytes.TrimSpace(raw[d.InputOffset():])) != 0 {
		return nil, errors.New("something after the object")
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return nil, errors.New("a key is missing")
		}
	}
	return m, nil
}

func text(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' { // null would leave the zero value and no error
		return "", errors.New("not a text")
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err
}

func number(raw json.RawMessage, bits int) (uint64, error) {
	if !uintRE.Match(raw) {
		return 0, errors.New("not a whole number")
	}
	return strconv.ParseUint(string(raw), 10, bits)
}

func unhex(raw json.RawMessage, to []byte) error {
	s, err := text(raw)
	if err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(to) || hex.EncodeToString(b) != s {
		return fmt.Errorf("not %d bytes in small hex letters", len(to))
	}
	copy(to, b)
	return nil
}

// Facts is a process as Windows describes it through a handle that is held.
type Facts struct {
	Image   string
	Created uint64
	Session uint32
}

// CheckTool: is this process the one the config names, in the Windows session the config names?
func (c Config) CheckTool(f Facts) error {
	switch {
	case !strings.EqualFold(f.Image, c.Tool.Image):
		return errors.New("parent: another program than the config names")
	case f.Created != c.Tool.Created:
		return errors.New("parent: another creation time than the config names")
	case f.Session != c.Session:
		return errors.New("parent: it runs in another Windows session than the config names")
	}
	return nil
}

// PubBin is pub.bin: what the tool registers this service's key from.
func PubBin(token [16]byte, pub ed25519.PublicKey) []byte {
	b := append([]byte("PLSP\x01"), token[:]...)
	return append(b, pub...)
}
