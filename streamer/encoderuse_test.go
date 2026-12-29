// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/rtp"

	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/packetize"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// badEnc gives good pictures, and from picture `bad` on an error, nothing, or it hangs.
type badEnc struct {
	*synth.FakeEncoder
	bad  int
	how  string
	n    int
	free chan struct{}
}

func (e *badEnc) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	if e.n++; e.bad > 0 && e.n >= e.bad {
		switch e.how {
		case "error":
			return nil, errors.New("ProcessOutput: 0x80004005")
		case "nothing":
			return nil, nil
		case "hang":
			<-e.free
		case "panic":
			panic("in the encoder")
		}
	}
	return e.FakeEncoder.Encode(f)
}

// What Config.EncoderUsed hears, for the PC's choice of the next session's encoder.
func TestWhatIsSaidOfTheEncoder(t *testing.T) {
	defer func(d time.Duration) { encoderProved = d }(encoderProved)
	encoderProved = time.Second
	for _, c := range []struct {
		name, how string
		bad       int
		want      string // the words, one after the other
	}{
		{"a good session", "", 0, "proved, over"},
		{"it fails at once", "error", 1, "over with a fault: ProcessOutput: 0x80004005"},
		{"it fails soon", "error", 10, "over with a fault: ProcessOutput: 0x80004005"},
		{"it fails later", "error", 60, "proved, over with a fault: ProcessOutput: 0x80004005"},
		{"it never gives anything", "nothing", 1, "over with a fault: it gave nothing"},
		{"it hangs", "hang", 5, "a fault: a call did not return: encoder Encode"},
		{"the worker dies in it", "panic", 5, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var said []string
			var last EncoderUse
			enc := &badEnc{how: c.how, bad: c.bad, free: make(chan struct{})}
			w := watch(t, func(cfg *Config) {
				cfg.FPS = 30
				cfg.NewSource = func() (FrameSource, error) { return &sized{w: 64, h: 64}, nil }
				cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) {
					enc.FakeEncoder = synth.NewFakeEncoder(media.H264, ec)
					return enc, nil
				}
				cfg.EncoderUsed = func(u EncoderUse) {
					mu.Lock()
					defer mu.Unlock()
					last = u
					switch {
					case u.Fault != "" && u.Over:
						said = append(said, "over with a fault: "+u.Fault)
					case u.Fault != "":
						said = append(said, "a fault: "+u.Fault)
					case u.Over:
						said = append(said, "over")
					case u.Proved:
						said = append(said, "proved")
					default:
						said = append(said, "nothing of use")
					}
				}
			})
			x := w.x
			rdy, start, done := make(chan ready, 1), make(chan *packetize.Packetizer, 1), make(chan struct{})
			pz, err := packetize.New(media.H264, 1, 1)
			if err != nil {
				t.Fatal(err)
			}
			go x.pace.Run(x.ctx.Done(), func(*rtp.Packet) {})
			go func() {
				defer func() { // here a panic ends only this; the real one ends the worker
					if p := recover(); p != nil && c.how != "panic" {
						panic(p)
					}
				}()
				x.captureLoop(rdy, start, done)
			}()
			<-rdy
			start <- pz
			time.Sleep(3 * time.Second)
			x.cancel(errors.New("over"))
			if c.how == "hang" {
				select {
				case <-w.hung:
				case <-time.After(5 * time.Second):
					t.Fatal("not seen as a hang")
				}
			} else {
				<-done
			}
			mu.Lock()
			got, u := strings.Join(said, ", "), last
			mu.Unlock()
			close(enc.free)
			<-done
			if !strings.HasPrefix(got, c.want) || strings.Count(got, ", ") != strings.Count(c.want, ", ") {
				t.Errorf("said: %s; want: %s", got, c.want)
			}
			if c.want == "" { // HasPrefix takes anything
				if got != "" {
					t.Errorf("said: %s; want: nothing", got)
				}
				return
			}
			if u.Codec != media.H264 || c.how == "" && u.Pictures < 30 {
				t.Errorf("%+v", u)
			}
		})
	}
}

// The share of the PC that a changing screen takes, as the choice of the next encoder reads it.
func TestTheShareOfThePC(t *testing.T) {
	for _, c := range []struct {
		name  string
		procs int
		fps   int           // new pictures a second
		cost  time.Duration // of processor time for one, everything that is done beside it included
		want  float64
	}{
		{"a VM, H.264, a scroll: 41 %", 2, 9, 87 * time.Millisecond, 0.39},
		{"the same VM, VP8", 2, 14, 21 * time.Millisecond, 0.147},
		{"a strong PC at 30 a second counts as at 15", 16, 30, 40 * time.Millisecond, 0.0375},
		{"few changes, much beside them", 4, 3, 100 * time.Millisecond, 0.075},
	} {
		var used time.Duration
		a := &afford{most: 30, procs: c.procs, used: func() time.Duration { return used }}
		now := time.Unix(1000, 0)
		for i := 0; i < 20*c.fps; i++ {
			now = now.Add(time.Second / time.Duration(c.fps))
			used += c.cost
			a.picture(now)
		}
		if len(a.shares) < 8 {
			t.Fatalf("%s: %d measurements in 20 s", c.name, len(a.shares))
		}
		for _, s := range a.shares {
			if s < c.want*0.97 || s > c.want*1.03 {
				t.Fatalf("%s: %v, want %v", c.name, s, c.want)
			}
		}
	}
}
