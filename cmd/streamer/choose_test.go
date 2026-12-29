// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

func TestWhichEncoderASessionGets(t *testing.T) {
	vm := &capture.Stats{Path: "dxgi", Adapter: basicRender, InSystemMemory: true}
	named := &capture.Stats{Path: "dxgi", Adapter: "VirtualBox Graphics Adapter (WDDM)", InSystemMemory: true}
	noCopy := &capture.Stats{Path: "dxgi", Adapter: basicRender}
	gdi, gdiNamed := &capture.Stats{Path: "gdi"}, &capture.Stats{Path: "gdi", Adapter: "Intel(R) UHD Graphics 770"}
	chip := &capture.Stats{Path: "dxgi", Adapter: "Intel(R) UHD Graphics 770"}
	const bad = "H.264 failed here"
	type m = map[string]string
	h264, vp8 := choice{motion: true, other: true}, choice{vp8: true, motion: true, other: true}
	for _, c := range []struct {
		name  string
		o     m
		pref  byte
		pic   *capture.Stats
		avoid string
		want  choice
	}{
		{"no chip", nil, 0, vm, "", vp8},
		{"no chip, only the name says it", nil, 0, noCopy, "", vp8},
		{"no chip, but a driver with a name of its own", nil, 0, named, "", vp8},
		{"no Desktop Duplication", nil, 0, gdi, "", vp8},
		{"no Desktop Duplication, but a name", nil, 0, gdiNamed, "", vp8},
		{"a chip", nil, 0, chip, "", h264},
		{"no screen open", nil, 0, nil, "", h264},
		{"auto by name", m{"encoder": "auto"}, 0, vm, "", vp8},
		{"no motion", m{"vp8_motion": "0"}, 0, vm, "", choice{vp8: true, other: true}},
		// what the PC remembers
		{"a chip, H.264 is not to be taken", nil, 0, chip, bad, vp8},
		{"no screen open, H.264 is not to be taken", nil, 0, nil, bad, vp8},
		{"H.264 asked for, all the same", m{"encoder": "h264"}, 0, chip, bad, choice{}},
		// options
		{"VP8 asked for, a chip", m{"encoder": "vp8"}, 0, chip, "", vp8},
		{"VP8 asked for, no screen open", m{"encoder": "vp8"}, 0, nil, "", vp8},
		{"H.264 asked for, no chip", m{"encoder": "h264"}, 0, vm, "", choice{}},
		// a new size or another screen: the browser has one codec for the whole session
		{"H.264 goes on", nil, pcctl.CodecH264, vm, bad, choice{}},
		{"VP8 goes on", nil, pcctl.CodecVP8, chip, "", choice{vp8: true, motion: true}},
	} {
		got := chooseEncoder(c.o, c.pref, c.pic, c.avoid)
		if got.why == "" {
			t.Errorf("%s: no reason for the log", c.name)
		}
		if got.why = ""; got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// The defaults without any option, and main.go reads them.
func TestTheDefaults(t *testing.T) {
	if encoderDefault != "auto" || vp8KeysDefault != "1" {
		t.Errorf("without options: encoder=%q vp8_keys=%q", encoderDefault, vp8KeysDefault)
	}
	if vp8RepairDefault != "" {
		t.Error("vp8_repair is on by default: it needs a server that knows it")
	}
	code := func(file string) string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(regexp.MustCompile(`(?m)^//.*$`).ReplaceAllString(string(b), ""))
	}
	s := code("main.go")
	for _, want := range []string{`opt(o, "vp8_keys", vp8KeysDefault) == "1"`, `vp8Keys && opt(o, "vp8_repair", vp8RepairDefault) == "1"`} {
		if strings.Count(s, want) != 1 {
			t.Errorf("main.go: %s is not there once", want)
		}
	}
}
