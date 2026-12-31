// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// The tool has the same file and the same test: it registers this service under one of these names.
func TestTheNamesAreTheOnesOfTheTool(t *testing.T) {
	raw, err := os.ReadFile("testdata/service-names.json")
	var names []string
	if err != nil || json.Unmarshal(raw, &names) != nil || !slices.Equal(names, ServiceNames) {
		t.Errorf("%q, %v", names, err)
	}
}

func TestOwnName(t *testing.T) {
	for _, n := range ServiceNames {
		if got := ownName([]string{n, "more"}); got != n {
			t.Errorf("%q: %q", n, got)
		}
	}
	if got := ownName([]string{"PROXYLINKSUPPORTSTREAM-2"}); got != ServiceNames[1] {
		t.Errorf("capitals: %q", got)
	}
	for _, args := range [][]string{nil, {}, {""}, {ProductName}, {ServiceName + "-5"}, {ServiceName + "-"}, {ServiceName + "-22"}, {"x", ServiceName}} {
		if got := ownName(args); got != "" {
			t.Errorf("%q: %q", args, got)
		}
	}
}

func TestOwnImage(t *testing.T) {
	const good = `"C:\Program Files\ProxyLink Support\stream\streamer.exe" support-service`
	if !ownImage(good) || !ownImage(` "c:\program files\proxylink support\stream\STREAMER.exe" support-service`) {
		t.Error("ours is not known")
	}
	for _, image := range []string{"", good[1:], good + " x", `"C:\Program Files\ProxyLink Stream\streamer.exe" support-service`, `"C:\Program Files\ProxyLink Support\stream\streamer.exe" service`} {
		if ownImage(image) {
			t.Errorf("%q passes", image)
		}
	}
}
