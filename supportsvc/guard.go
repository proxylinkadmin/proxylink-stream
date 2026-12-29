// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// The tool starts this service BEFORE it installs anything: before WireGuard, before the tunnel, before
// Windows' setting for Ctrl+Alt+Del. Until config.json is there the service shows nothing and connects to
// nothing. It only watches the tool: when that is gone, whatever ended it, what it made is removed at once
// (leftovers.go), and nobody has to open the tool again.
//
// The service starts with Windows for as long as a session lasts. After a power cut it finds its guard.json,
// whose tool no longer runs, and does the same.

// GuardName is the tool's first file: who it is. The tool writes it before it registers the service.
const GuardName = "guard.json"

// Guard is guard.json, checked.
type Guard struct {
	Tool    ToolID
	Session uint32
}

var guardKeys = []string{"v", "version", "tool", "windows_session"}

// ParseGuard is as strict as ParseConfig.
func ParseGuard(raw []byte, version string) (g Guard, err error) {
	if len(raw) > MaxConfig {
		return g, errors.New("guard: larger than 4096 bytes")
	}
	m, err := object(raw, guardKeys)
	if err != nil {
		return g, fmt.Errorf("guard: %w", err)
	}
	var t map[string]json.RawMessage
	if t, err = object(m["tool"], toolKeys); err != nil {
		return g, fmt.Errorf("guard: tool: %w", err)
	}
	if string(m["v"]) != "1" {
		return g, errors.New("guard: v is not 1")
	}
	if s, err := text(m["version"]); err != nil || s != version || !VersionRE.MatchString(s) {
		return g, errors.New("guard: another version than this program's")
	}
	if g.Tool, err = tool(t); err != nil {
		return g, err
	}
	n, err := number(m["windows_session"], 32)
	if err != nil || n == 0 || n == NoSession {
		return g, errors.New("guard: windows_session is not a person's session")
	}
	g.Session = uint32(n)
	return g, nil
}

// watched is what the watching came to.
type watched int

const (
	settingsCame watched = iota // config.json is there, or there never was a guard.json
	askedToStop
	toolWent
	notOurs // guard.json is not one of the tool's: nothing is touched
)

const guardTries = 40 // ten seconds

// watch is the time before config.json. logf is nil when there was nothing to watch.
func watch(h Host, stop <-chan struct{}) (w watched, g Guard, logf func(string, ...any)) {
	var raw []byte
	var err error
	for try := 1; ; try++ {
		if raw, err = h.ReadGuard(); err == nil || errors.Is(err, os.ErrNotExist) {
			break
		}
		// A security program can hold the file, and just after a start of Windows more than that can fail. Whoever
		// gives up here leaves everything on the PC.
		if try == guardTries {
			h.Say("support: " + GuardName + " could not be read, nothing is touched: " + err.Error())
			return notOurs, g, nil
		}
		select {
		case <-stop:
			return askedToStop, g, nil
		case <-time.After(tickEvery):
		}
	}
	if err != nil {
		return settingsCame, g, nil
	}
	if g, err = ParseGuard(raw, Version); err != nil {
		h.Say("support: nothing is touched: " + err.Error())
		return notOurs, g, nil
	}
	logf = h.OpenLog()
	var parent Parent
	defer func() {
		if parent != nil {
			parent.Close()
		}
	}()
	said := ""
	for {
		var done <-chan struct{}
		if parent == nil {
			parent, err = toolOf(h, g)
			if errors.Is(err, ErrToolGone) {
				return toolWent, g, logf
			}
			if err != nil && err.Error() != said { // Windows did not say: asked again
				said = err.Error()
				logf("support: the tool could not be asked about: %v", err)
			}
		}
		if parent != nil {
			if parent.Gone() {
				return toolWent, g, logf
			}
			if h.ConfigThere() {
				return settingsCame, g, logf
			}
			done = parent.Done()
		}
		select {
		case <-stop:
			return askedToStop, g, logf
		case <-done:
		case <-time.After(tickEvery):
		}
	}
}

// toolOf opens the process guard.json names. Another one with its number, as after a restart of Windows, means
// that the tool is gone. Only an answer of Windows counts: what it did not say is another error.
func toolOf(h Host, g Guard) (Parent, error) {
	p, err := h.OpenParent(g.Tool.PID)
	if err != nil {
		return nil, err
	}
	f, err := p.Facts()
	// The time first, and alone: Windows does not say the path of every process of its own.
	if f.Created != 0 && f.Created != g.Tool.Created || err == nil && !strings.EqualFold(f.Image, g.Tool.Image) {
		err = ErrToolGone
	}
	if err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}
