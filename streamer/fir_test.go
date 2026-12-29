// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"net"
	"testing"
	"time"

	"github.com/pion/rtcp"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcleg"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

type repairs struct {
	*synth.FakeEncoder
	keys, asked int
}

func (e *repairs) RequestKeyFrame()       { e.keys++ }
func (e *repairs) RequestRepair(n uint64) { e.asked++ }
func (e *repairs) Number() uint64         { return 100 }

// Whoever comes into a picture that runs has none yet. The server says so with FIR, and that gives a
// whole key frame also with vp8_repair on; PLI (a picture was lost) is repaired without one, as before.
func TestSeatsFIRGivesAWholeKeyFrame(t *testing.T) {
	for _, repair := range []bool{true, false} {
		for _, fir := range []bool{true, false} {
			enc := &repairs{FakeEncoder: synth.NewFakeEncoder(media.VP8, media.EncoderConfig{W: 64, H: 64, FPS: 30})}
			x := &sess{a: &Agent{cfg: Config{Repair: repair}}}
			x.enc = enc
			now := time.Now()
			for n := uint64(1); n <= 100; n++ { // what the viewers have
				x.shown.add(n, now.Add(time.Duration(n-100)*100*time.Millisecond), n == 1)
			}
			keys, err := pcleg.Derive([32]byte{}, [16]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			_, dec, err := keys.Contexts(true)
			if err != nil {
				t.Fatal(err)
			}
			out, _, err := keys.Contexts(false)
			if err != nil {
				t.Fatal(err)
			}
			var p rtcp.Packet = &rtcp.PictureLossIndication{SenderSSRC: 1, MediaSSRC: 2}
			if fir {
				p = &rtcp.FullIntraRequest{SenderSSRC: 1, MediaSSRC: 2, FIR: []rtcp.FIREntry{{SSRC: 2, SequenceNumber: 1}}}
			}
			b, err := rtcp.Marshal([]rtcp.Packet{p})
			if err == nil {
				b, err = out.EncryptRTCP(nil, b, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			mine, theirs := net.Pipe()
			done := make(chan struct{})
			go func() { x.rtcpLoop(theirs, dec); close(done) }()
			if _, err := mine.Write(b); err != nil {
				t.Fatal(err)
			}
			mine.Close()
			<-done
			wantKeys, wantRepairs := 1, 0
			if repair && !fir {
				wantKeys, wantRepairs = 0, 1
			}
			if enc.keys != wantKeys || enc.asked != wantRepairs {
				t.Errorf("repair %v, FIR %v: %d key frames and %d repairs", repair, fir, enc.keys, enc.asked)
			}
		}
	}
}
