// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"bytes"
	"testing"
)

var (
	sps = []byte{0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f}
	pps = []byte{0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80}
	idr = []byte{0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00, 0x33}
	p   = []byte{0, 0, 1, 0x41, 0x9a, 0x24}
)

func cat(bs ...[]byte) []byte { return bytes.Join(bs, nil) }

func TestAnnexBWithHeadersIsLeftAlone(t *testing.T) {
	in := cat(sps, pps, idr)
	u := normalize(in, cat(sps, pps))
	if !u.key || u.converted || u.headerAdded || u.unknown || !bytes.Equal(u.data, in) {
		t.Fatalf("%+v", u)
	}
}

func TestIDRWithoutHeadersGetsThem(t *testing.T) {
	u := normalize(idr, cat(sps, pps))
	if !u.key || !u.headerAdded || !bytes.Equal(u.data, cat(sps, pps, idr)) {
		t.Fatalf("%+v", u)
	}
	// With no sequence header known there is nothing to add; it is still key.
	u = normalize(idr, nil)
	if !u.key || u.headerAdded || !bytes.Equal(u.data, idr) {
		t.Fatalf("%+v", u)
	}
}

func TestPFrameIsNotKeyAndGetsNoHeader(t *testing.T) {
	u := normalize(p, cat(sps, pps))
	if u.key || u.headerAdded || !bytes.Equal(u.data, p) {
		t.Fatalf("%+v", u)
	}
}

func TestLengthPrefixedIsRewritten(t *testing.T) {
	avcc := cat([]byte{0, 0, 0, 4}, sps[4:], []byte{0, 0, 0, 4}, pps[4:], []byte{0, 0, 0, 5}, idr[4:])
	u := normalize(avcc, nil)
	if !u.converted || !u.key || u.headerAdded || !bytes.Equal(u.data, cat(sps, pps, idr)) {
		t.Fatalf("%+v % x", u, u.data)
	}
}

func TestGarbageIsPassedOnAndSaidSo(t *testing.T) {
	g := []byte{9, 9, 9, 9, 9, 9, 9}
	u := normalize(g, cat(sps, pps))
	if !u.unknown || u.key || !bytes.Equal(u.data, g) {
		t.Fatalf("%+v", u)
	}
	if u := normalize(nil, nil); !u.unknown {
		t.Fatalf("empty: %+v", u)
	}
}

func TestSliceTypeBitsOfIDRAreMasked(t *testing.T) {
	// nal_ref_idc bits vary; only the low 5 bits are the type.
	in := cat(sps, pps, []byte{0, 0, 1, 0x25, 1, 2, 3})
	if u := normalize(in, nil); !u.key {
		t.Fatal("0x25 is an IDR slice")
	}
}

// normalize counts NAL units and slices on what it hands out,
// after a rewrite from length-prefixed form and after SPS/PPS were added.
func TestNormalizeCountsSlices(t *testing.T) {
	for _, c := range []struct {
		name         string
		raw, hdr     []byte
		nals, slices int
	}{
		{"key frame with headers, one slice", cat(sps, pps, idr), nil, 3, 1},
		{"IDR alone, headers added", idr, cat(sps, pps), 3, 1},
		{"P frame, 4 slices", cat(p, p, p, p), nil, 4, 4},
		{"length-prefixed, 2 IDR slices", []byte{0, 0, 0, 4, 0x65, 1, 2, 3, 0, 0, 0, 4, 0x65, 4, 5, 6}, nil, 2, 2},
	} {
		u := normalize(c.raw, c.hdr)
		if u.nals != c.nals || u.slices != c.slices {
			t.Errorf("%s: %d units, %d slices; want %d, %d", c.name, u.nals, u.slices, c.nals, c.slices)
		}
	}
}
