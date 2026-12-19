// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcleg

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp"
)

func TestSRTPBothWaysAndNothingElse(t *testing.T) {
	var sec [32]byte
	var sid [16]byte
	_, _ = rand.Read(sec[:])
	_, _ = rand.Read(sid[:])
	k, _ := Derive(sec, sid)
	pcEnc, pcDec, err := k.Contexts(true)
	if err != nil {
		t.Fatal(err)
	}
	rEnc, rDec, _ := k.Contexts(false)

	p := &rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: 9, SSRC: 77, PayloadType: 96}, Payload: []byte("frame bytes")}
	h := Stamp(p.Header, time.Now().Add(-time.Second), time.Now())
	b, _ := (&rtp.Packet{Header: h, Payload: p.Payload}).Marshal()
	ct, err := pcEnc.EncryptRTP(nil, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := rDec.DecryptRTP(nil, ct, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	var got rtp.Packet
	_ = got.Unmarshal(pt)
	if us, ok := SendTime(&got.Header); !ok || us < 900_000 {
		t.Fatalf("send time %d %v", us, ok)
	}
	if len(p.Header.Extensions) != 0 {
		t.Fatal("Stamp changed the cached header")
	}
	// the same packet again: refused by the replay window
	if _, err := rDec.DecryptRTP(nil, ct, nil); err == nil {
		t.Fatal("a replayed packet was accepted")
	}
	// a packet under ANOTHER session's key: refused
	var sid2 [16]byte
	sid2[0] = 1
	k2, _ := Derive(sec, sid2)
	e2, _, _ := k2.Contexts(true)
	b3, _ := (&rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: 10, SSRC: 77}, Payload: []byte("x")}).Marshal()
	ct2, _ := e2.EncryptRTP(nil, b3, nil)
	if _, err := rDec.DecryptRTP(nil, ct2, nil); err == nil {
		t.Fatal("another session's packet was accepted")
	}
	// plain RTP: refused
	if _, err := rDec.DecryptRTP(nil, b3, nil); err == nil {
		t.Fatal("plain RTP was accepted")
	}
	// RTCP the other way
	r, _ := rtcp.Marshal([]rtcp.Packet{&rtcp.PictureLossIndication{SenderSSRC: 1, MediaSSRC: 77}})
	rc, _ := rEnc.EncryptRTCP(nil, r, nil)
	if _, err := pcDec.DecryptRTCP(nil, rc, nil); err != nil {
		t.Fatalf("rtcp: %v", err)
	}
	// the PC cannot be fed RTCP it would encrypt itself (direction keys differ)
	pc2, _ := pcEnc.EncryptRTCP(nil, r, nil)
	if _, err := pcDec.DecryptRTCP(nil, pc2, nil); err == nil {
		t.Fatal("the two directions share a key")
	}
}

// A retransmission far behind the newest packet is still accepted.
func TestALateRetransmissionPassesTheReplayWindow(t *testing.T) {
	var sec [32]byte
	var sid [16]byte
	k, _ := Derive(sec, sid)
	enc, _, _ := k.Contexts(true)
	_, dec, _ := k.Contexts(false)
	pkts := map[uint16][]byte{}
	for s := uint16(0); s < 600; s++ {
		b, _ := (&rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: s, SSRC: 5}, Payload: []byte{1}}).Marshal()
		ct, _ := enc.EncryptRTP(nil, b, nil)
		pkts[s] = ct
		if s != 100 {
			if _, err := dec.DecryptRTP(nil, ct, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := dec.DecryptRTP(nil, pkts[100], nil); err != nil {
		t.Fatalf("a packet 500 behind was refused: %v", err)
	}
}

func TestNackGen(t *testing.T) {
	g := NewNackGen()
	t0 := time.Unix(1000, 0)
	g.Got(1, t0)
	g.Got(2, t0)
	if n := g.Got(6, t0); n != 3 {
		t.Fatalf("holes %d", n)
	}
	if a, _ := g.Due(t0.Add(time.Millisecond)); len(a) != 0 {
		t.Fatal("asked inside the reorder grace")
	}
	a, _ := g.Due(t0.Add(10 * time.Millisecond))
	if len(a) != 3 {
		t.Fatalf("asked %v", a)
	}
	if a, _ := g.Due(t0.Add(20 * time.Millisecond)); len(a) != 0 {
		t.Fatal("asked again within a round trip")
	}
	g.Got(4, t0.Add(30*time.Millisecond))
	a, _ = g.Due(t0.Add(90 * time.Millisecond))
	if len(a) != 2 || g.Repaired != 1 {
		t.Fatalf("second ask %v, repaired %d", a, g.Repaired)
	}
	_, ab := g.Due(t0.Add(2 * time.Second))
	if ab != 2 || g.Open() != 0 {
		t.Fatalf("given up %d open %d", ab, g.Open())
	}
	g.Got(65535, t0)
	if n := g.Got(1, t0); n > 1000 {
		t.Fatal("wrap")
	}
}

func TestUnwrap(t *testing.T) {
	var u Unwrap
	a := u.Next(0xFFFFFF00)
	b := u.Next(0x00000100)
	if b-a != 0x200 {
		t.Fatalf("wrap %d", b-a)
	}
	if c := u.Next(0xFFFFFFF0); c != a+0xF0 {
		t.Fatalf("late %d", c-a)
	}
}
