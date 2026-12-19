// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"sync"
	"testing"
	"time"
)

// The PC acknowledges an upload every frame it wrote (TimeEvery), and
// ingest times each ack from when it wrote the frame the ack closes: the
// reading of the relay -> PC direction the controller now uses (ratectl.Path).
// Every byte is acknowledged exactly once, nothing is
// outstanding after the end, and the app host still hears progress per
// AckEvery, not per frame.
func TestEveryUploadFrameIsTimed(t *testing.T) {
	rg := newRig(t)
	var mu sync.Mutex
	var acks, bytes int
	var maxRTT time.Duration
	rg.upAck = func(at time.Time, rtt time.Duration, n int) {
		mu.Lock()
		acks++
		bytes += n
		maxRTT = max(maxRTT, rtt)
		mu.Unlock()
	}
	rg.start()
	data := randBytes(3<<20 + 777)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "timed.bin"}); r != OK {
		t.Fatalf("upload: %s", r)
	}
	mu.Lock()
	defer mu.Unlock()
	frames := (len(data) + DataMsg - 1) / DataMsg
	t.Logf("%d frames, %d timed acks, %d bytes acknowledged, longest round trip %s", frames, acks, bytes, maxRTT)
	if bytes != len(data) {
		t.Fatalf("acknowledged %d of %d bytes", bytes, len(data))
	}
	if acks < frames*9/10 {
		t.Fatalf("only %d acks for %d frames: the PC does not ack every frame", acks, frames)
	}
	if o := rg.ingest.OldestUnacked(time.Now()); o != 0 {
		t.Fatalf("%s outstanding after the end", o)
	}
}

// An older PC that acks per MiB acks every AckEvery. Its acks
// are no reading of the path: ingest never calls UpAck for them and its
// frames' ages are never "the oldest outstanding", so the controller sees no
// path at all (as before per-frame acks). Before the fix every 1 MiB ack made a
// baseline, and between acks the oldest frame aged up to 1 MiB / rate: 2.8 s
// at 3 Mbit/s read as queue, cut, the floor.
func TestOldPCAckingPerMiBGivesNoReading(t *testing.T) {
	rg := newRig(t)
	rg.ackStep = AckEvery
	var mu sync.Mutex
	acks := 0
	rg.upAck = func(at time.Time, rtt time.Duration, n int) {
		mu.Lock()
		acks++
		mu.Unlock()
	}
	rg.start()
	data := randBytes(3<<20 + 777)
	if _, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "old.bin"}); r != OK {
		t.Fatalf("upload: %s", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if acks != 0 {
		t.Fatalf("%d path readings from a PC that acks per MiB", acks)
	}
}

// The oldest frame: an upload whose PC has not shown per-frame acks has
// no "oldest outstanding" (its stamps are kept only to be dropped).
func TestOldestUnackedOnlyForPerFrameUploads(t *testing.T) {
	g := &Ingest{stamps: map[uint64][]stamp{}}
	at := time.Now().Add(-2 * time.Second)
	g.stamps[7] = []stamp{{end: DataMsg, at: at}, {end: 2 * DataMsg, at: at}}
	if o := g.OldestUnacked(time.Now()); o != 0 {
		t.Fatalf("oldest %s for an upload whose PC never acked a frame", o)
	}
	// an old PC's ack (1 MiB) does not mark it
	g.stamps[7] = append(g.stamps[7], stamp{end: AckEvery + DataMsg, at: at})
	if _, _, timed := g.stampsAck(7, AckEvery, perFrameAck(0, AckEvery, 8<<20)); timed {
		t.Fatal("a 1 MiB ack marked the upload as acked per frame")
	}
	if o := g.OldestUnacked(time.Now()); o != 0 {
		t.Fatalf("oldest %s after a 1 MiB ack", o)
	}
	// the last ack of a small file says nothing either
	if perFrameAck(0, 9000, 9000) {
		t.Fatal("the closing ack of a small file counted as per-frame")
	}
	// a per-frame ack does
	if _, _, timed := g.stampsAck(7, AckEvery+DataMsg, perFrameAck(AckEvery, AckEvery+DataMsg, 8<<20)); !timed {
		t.Fatal("a one-frame ack did not mark the upload")
	}
	g.stamps[7] = append(g.stamps[7], stamp{end: AckEvery + 2*DataMsg, at: at})
	if o := g.OldestUnacked(time.Now()); o < time.Second {
		t.Fatalf("oldest %s for a per-frame upload", o)
	}
}
