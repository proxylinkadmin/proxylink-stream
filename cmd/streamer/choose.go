// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"

	"github.com/proxylinkadmin/proxylink-stream/capture"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// Which encoder a session gets. The PC decides alone, when the session starts; the server takes both, and a session
// never changes its codec. The first row that fits counts:
//
//	option encoder=h264                                     H.264, and nothing else
//	option encoder=vp8                                      the built-in VP8
//	H.264 gave no picture here, or failed while encoding    VP8, for a week, then longer (remember.go)
//	H.264 cost more than costlyShare of this PC             VP8, for a month (remember.go)
//	Windows draws in ordinary memory, or the screen could
//	not be opened with Desktop Duplication                  VP8
//	every other PC: a graphics chip draws                   H.264
//
// H.264 is Microsoft's (or a chip's, option h264=mf). One that does not open is replaced by the other, except with
// encoder=h264. VP8 has its motion and its new key frames wherever it is used (options vp8_motion=0, vp8_keys=0).
const (
	encoderDefault = "auto"
	vp8KeysDefault = "1"
	// vp8RepairDefault: off. It needs a server that sends FIR to whoever has no picture yet (streamer.Config.Repair).
	vp8RepairDefault = ""
)

// basicRender: the adapter's name where there is no graphics chip.
const basicRender = "Microsoft Basic Render Driver"

type choice struct {
	vp8    bool
	motion bool   // with VP8, also when it stands in: a scroll is sent as motion, a still screen costs nothing (vp8enc/motion.go)
	other  bool   // when it does not open, the other one is tried
	why    string // for the log
}

// noChip: why Windows draws this screen without a graphics chip, "" when a chip draws. The memory the picture is in
// is the sign, for a driver may have any name. Without Desktop Duplication nothing is known of a chip.
func noChip(p *capture.Stats) string {
	switch {
	case p.Path != "dxgi" || p.Adapter == "":
		return "Desktop Duplication did not open"
	case p.InSystemMemory || p.Adapter == basicRender:
		return fmt.Sprintf("Windows draws in ordinary memory (%q)", p.Adapter)
	}
	return ""
}

// chooseEncoder: o are the worker options, pref what the session needs (0: it is free), pic what the capture says
// of itself; nil: no screen is open, as in the readiness check. avoid: why H.264 is not to be taken on this PC, ""
// when nothing speaks against it.
func chooseEncoder(o map[string]string, pref byte, pic *capture.Stats, avoid string) choice {
	name := opt(o, "encoder", encoderDefault)
	motion := opt(o, "vp8_motion", "1") == "1"
	switch pref {
	case pcctl.CodecH264:
		return choice{why: "the session needs H.264"}
	case pcctl.CodecVP8:
		return choice{vp8: true, motion: motion, why: "the session needs VP8"}
	}
	vp8 := func(why string) choice { return choice{vp8: true, motion: motion, other: true, why: why} }
	h264 := func(why string) choice { return choice{motion: motion, other: true, why: why} }
	switch {
	case name == "h264":
		return choice{why: "option encoder=h264"}
	case name == "vp8":
		return vp8("option encoder=vp8")
	case avoid != "":
		return vp8(avoid)
	case pic == nil:
		return h264("no screen is open")
	}
	if why := noChip(pic); why != "" {
		return vp8(why)
	}
	return h264(fmt.Sprintf("a graphics chip draws (%q)", pic.Adapter))
}
