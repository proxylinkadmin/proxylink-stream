// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/devkey"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/streamer"
)

// pc: a PC whose worker is started again and again over the same store.
type pc struct {
	t   *testing.T
	st  devkey.Store
	now time.Time
	m   *memory
}

func newPC(t *testing.T) *pc {
	p := &pc{t: t, st: devkey.Store{Dir: t.TempDir()}, now: time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)}
	p.start()
	return p
}

func (p *pc) start() {
	p.m = &memory{now: func() time.Time { return p.now }, logf: p.t.Logf,
		read:  func() ([]byte, error) { return p.st.Read(devkey.FileEncoder) },
		write: func(b []byte) error { return p.st.ReplacePublic(devkey.FileEncoder, b) }}
	p.m.load()
}

func (p *pc) want(what string, vp8 bool) {
	p.t.Helper()
	if got := p.m.avoid(); (got != "") != vp8 {
		p.t.Errorf("%s: H.264 is avoided: %q, want %v", what, got, vp8)
	}
}

func h264(u streamer.EncoderUse) streamer.EncoderUse { u.Codec = media.H264; return u }

const day = 24 * time.Hour

func TestH264ThatFailsIsNotTakenAgain(t *testing.T) {
	p := newPC(t)
	p.want("a new PC", false)
	p.m.begins()
	p.m.used(h264(streamer.EncoderUse{Fault: "ProcessOutput: 0x80004005", Over: true}))
	p.want("the next session", true)
	p.start()
	p.want("after a restart", true)
	if why := p.m.avoid(); !strings.Contains(why, "0x80004005") || !strings.Contains(why, "2027-01-04") {
		t.Errorf("the log does not say why and until when: %s", why)
	}
	p.m.used(streamer.EncoderUse{Codec: media.VP8, Pictures: 900, Over: true})
	p.want("after a session with VP8", true)
	p.now = p.now.Add(7*day + time.Hour)
	p.want("a week later", false)
	// it fails again: twice as long, and so on up to 8 weeks
	for _, days := range []int{14, 28, 56, 56} {
		p.m.begins()
		p.m.used(h264(streamer.EncoderUse{Fault: "again"}))
		p.now = p.now.Add(time.Duration(days)*day - time.Hour)
		p.start()
		p.want("shortly before the end", true)
		p.now = p.now.Add(2 * time.Hour)
		p.want("after it", false)
	}
	// a whole session without a fault, and it begins at a week again
	p.m.used(h264(streamer.EncoderUse{Pictures: 900, Over: true}))
	p.start()
	p.m.used(h264(streamer.EncoderUse{Fault: "again"}))
	p.now = p.now.Add(7*day + time.Hour)
	p.want("a week after a first failure", false)
}

// The worker crashed, or was ended because a call hung, before H.264 gave a picture.
func TestAWorkerThatEndsWithoutAPicture(t *testing.T) {
	p := newPC(t)
	p.m.begins()
	p.start()
	p.want("after a crash before the first picture", true)
	p.now = p.now.Add(day + time.Hour)
	p.want("a day later: it may have been a shutdown", false)
	p.m.begins()
	p.start()
	p.now = p.now.Add(13 * day)
	p.want("the second time it is none", true)

	p = newPC(t)
	p.m.begins()
	p.m.used(h264(streamer.EncoderUse{Pictures: 900, Proved: true}))
	p.start()
	p.want("the worker ended after a minute of pictures, for another reason", false)

	p = newPC(t)
	p.m.begins()
	p.m.used(h264(streamer.EncoderUse{Pictures: 1})) // pictures, but not for a minute
	p.start()
	p.want("a crash just after the first picture", true)
	p.now = p.now.Add(day + time.Hour)
	p.want("a day later", false)

	p = newPC(t)
	p.m.begins()
	p.m.used(h264(streamer.EncoderUse{Over: true})) // the person closed the page at once
	p.start()
	p.want("a session that ended in good order before its first picture", false)

	p = newPC(t)
	p.m.begins()
	p.m.notOpened() // VP8 stood in
	p.start()
	p.want("it did not open", false)
}

// One fault after good pictures says little of this PC: a day. The next one without a good session in between counts
// as any other.
func TestAFaultAfterGoodPictures(t *testing.T) {
	p := newPC(t)
	bad := func() {
		p.m.begins()
		p.m.used(h264(streamer.EncoderUse{Pictures: 9000, Fault: "ProcessOutput: 0x80004005", Over: true}))
		p.start()
	}
	for range 3 { // a good session in between: a day each time
		bad()
		p.now = p.now.Add(day - time.Hour)
		p.want("within the day", true)
		p.now = p.now.Add(2 * time.Hour)
		p.want("a day later", false)
		p.m.begins()
		p.m.used(h264(streamer.EncoderUse{Pictures: 900, Over: true}))
	}
	bad()
	p.now = p.now.Add(day + time.Hour)
	bad()
	p.now = p.now.Add(13 * day)
	p.want("twice in a row", true)
}

func TestH264ThatCostsTooMuch(t *testing.T) {
	many := func(n int, s float64) []float64 {
		v := make([]float64, n)
		for i := range v {
			v[i] = s
		}
		return v
	}
	for _, c := range []struct {
		name   string
		shares []float64
		vp8    bool
	}{
		{"a VM, 2 processors, a scroll", many(20, 0.41), true},
		{"a strong PC", many(200, 0.03), false},
		{"just at the share", many(200, costlyShare), false},
		{"too short to say", many(costlyLeast-1, 0.9), false},
		{"for a moment only", append(many(20, 0.05), many(15, 0.8)...), false},
		{"nothing moved", nil, false},
	} {
		p := newPC(t)
		p.m.begins()
		p.m.used(h264(streamer.EncoderUse{Pictures: 500, Over: true, Shares: c.shares}))
		p.start()
		p.want(c.name, c.vp8)
		p.now = p.now.Add(31 * day)
		p.want(c.name+", a month later", false)
	}
	// tried again after the month, and now it is cheap
	p := newPC(t)
	p.m.used(h264(streamer.EncoderUse{Pictures: 500, Over: true, Shares: many(20, 0.5)}))
	p.m.used(h264(streamer.EncoderUse{Pictures: 500, Over: true, Shares: many(20, 0.1)}))
	p.want("cheap now", false)
}

func TestTheNotesAreNeverInTheWay(t *testing.T) {
	p := newPC(t)
	for _, b := range []string{"", "{", "[]", `{"failed":"yesterday"}`, "\x00\x00"} {
		if err := p.st.ReplacePublic(devkey.FileEncoder, []byte(b)); err != nil {
			t.Fatal(err)
		}
		p.start()
		p.want("a damaged file", false)
	}
	// a clock that was wrong does not hold for ever
	p.now = p.now.Add(3000 * day)
	p.m.used(h264(streamer.EncoderUse{Fault: "x"}))
	p.now = p.now.Add(-3000 * day)
	p.want("written with a clock years ahead", false)
	// a store that cannot be written: this process still knows it
	p.m.write = func([]byte) error { return errors.New("full") }
	p.m.used(h264(streamer.EncoderUse{Fault: "x"}))
	p.want("a full disk", true)
	// a support session keeps nothing on the PC
	s := &memory{now: time.Now, logf: t.Logf}
	s.load()
	s.used(h264(streamer.EncoderUse{Fault: "x"}))
	if s.avoid() == "" {
		t.Error("not even remembered in the process")
	}
}

// The readiness check meets an H.264 that opens and fails: the PC is ready all the same, with VP8.
func TestTheCheckRemembersToo(t *testing.T) {
	p := newPC(t)
	var asked []bool
	c := readyChecks(nil, func(pref byte, ec media.EncoderConfig) (media.Encoder, error) {
		ch := chooseEncoder(nil, pref, nil, p.m.avoid())
		asked = append(asked, ch.vp8)
		if ch.vp8 {
			return &checkEnc{codec: media.VP8}, nil
		}
		p.m.begins()
		return &checkEnc{codec: media.H264, err: errors.New("broken")}, nil
	}, p.m.used, 30, 1_500_000)
	if err := c.Encoder(); err != nil || len(asked) != 2 || asked[0] || !asked[1] {
		t.Fatalf("asked for VP8: %v, error %v", asked, err)
	}
	p.start()
	p.want("the first session after the check", true)

	// a good check ends in good order: the worker may end at any time after it
	p = newPC(t)
	c = readyChecks(nil, func(byte, media.EncoderConfig) (media.Encoder, error) {
		p.m.begins()
		return &checkEnc{codec: media.H264}, nil
	}, p.m.used, 30, 1_500_000)
	if err := c.Encoder(); err != nil {
		t.Fatal(err)
	}
	p.start()
	p.want("after a good check", false)
}

type checkEnc struct {
	codec media.Codec
	err   error
}

func (e *checkEnc) Name() string       { return "check" }
func (e *checkEnc) Codec() media.Codec { return e.codec }
func (e *checkEnc) Encode(*media.Frame) (*media.EncodedFrame, error) {
	return &media.EncodedFrame{Codec: e.codec, Data: []byte{1}, Key: true}, e.err
}
func (e *checkEnc) SetBitrate(int)   {}
func (e *checkEnc) RequestKeyFrame() {}
func (e *checkEnc) Close() error     { return nil }
