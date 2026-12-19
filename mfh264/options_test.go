// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"encoding/json"
	"reflect"
	"testing"
)

// The worker sends Options to the encoder host as JSON: every
// field but Logf must cross, and a Logf must not stop the marshalling.
func TestOptionsCrossToTheEncoderHost(t *testing.T) {
	o := Options{BufferMs: 100, MinQP: 20, MaxQP: 40, RateMode: "quality", KeyAtKbps: 300, MaxRatePct: 150,
		Quality: 60, QualityVsSpeed: 30, QVSSet: true, EncodeQP: 28, FrameQP: true, CutGuard: true, CutMAD: 12,
		CutCapMs: 90, OwnRC: true, RCRiskPct: 25, RCStartPct: 50, IntraRefreshValue: 0, Slices: "one", Threads: 1,
		Logf: func(string, ...any) {}}
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var back Options
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	o.Logf = nil
	if !reflect.DeepEqual(o, back) {
		t.Fatalf("%+v\n%+v", o, back)
	}
}
