// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package capture

import (
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

func ms(n int) time.Time { return time.Unix(1000, 0).Add(time.Duration(n) * time.Millisecond) }

func TestTheEmptyFirstFrameIsNotHandedOut(t *testing.T) {
	var b blackWatch
	if b.picture(ms(0), true) != blackHold || b.nothing(ms(16)) != blackHold {
		t.Fatal("the empty first frame was handed out")
	}
	if b.picture(ms(124), false) != blackPass || b.nothing(ms(5000)) != blackPass {
		t.Fatal("the real picture was not")
	}
}

// The display is off, or the driver gives only black: whether one black picture came or many, GDI is asked.
func TestOnlyBlackAsksGDI(t *testing.T) {
	for _, many := range []bool{false, true} {
		var b blackWatch
		b.picture(ms(0), true)
		for at := 16; at < 1000; at += 16 {
			got := b.nothing(ms(at))
			if many {
				got = b.picture(ms(at), true)
			}
			if want := map[bool]blackAct{false: blackHold, true: blackAsk}[at >= 500]; got != want {
				t.Fatalf("many %v, after %d ms: %d, want %d", many, at, got, want)
			}
		}
	}
}

// A new duplication that gives nothing at all is asked about too; a still screen later is not.
func TestNoFirstFrameAsksGDI(t *testing.T) {
	var b blackWatch
	if b.nothing(ms(0)) != blackHold || b.nothing(ms(499)) != blackHold || b.nothing(ms(500)) != blackAsk {
		t.Fatal("GDI was not asked")
	}
	b = blackWatch{}
	b.nothing(ms(0))
	b.picture(ms(100), false)
	if b.nothing(ms(60000)) != blackPass {
		t.Fatal("a still screen is not a missing picture")
	}
}

// A screen that is really black is shown black, once GDI has said so, and GDI is asked again now and then.
func TestAScreenThatIsReallyBlack(t *testing.T) {
	var b blackWatch
	b.picture(ms(0), true)
	if b.nothing(ms(500)) != blackAsk || !b.isAgreed(ms(500)) {
		t.Fatal("the black picture is owed to the viewer")
	}
	if b.picture(ms(600), true) != blackPass || b.nothing(ms(5400)) != blackPass {
		t.Fatal("asked again too soon")
	}
	if b.nothing(ms(5500)) != blackAsk || b.isAgreed(ms(5500)) {
		t.Fatal("not asked again, or the picture was owed twice")
	}
}

// Black after a real picture is shown at once (a video that fades), and GDI is asked if it stays.
func TestBlackAfterAPicture(t *testing.T) {
	var b blackWatch
	b.picture(ms(0), false)
	if b.picture(ms(100), true) != blackPass || b.nothing(ms(599)) != blackPass || b.nothing(ms(600)) != blackAsk {
		t.Fatal("held, or never asked")
	}
	b.picture(ms(610), false)
	if b.picture(ms(5000), true) != blackPass {
		t.Fatal("the earlier black still counts")
	}
}

func TestTheWayBackIsTriedLessAndLessOften(t *testing.T) {
	d := dxgiRetryEvery
	for _, want := range []int{20, 40, 80, 160, 300, 300} {
		if d = retryAfterBlack(d); d != time.Duration(want)*time.Second {
			t.Fatalf("%s, want %d s", d, want)
		}
	}
}

func TestAllBlack(t *testing.T) {
	for _, w := range []int{1, 2, 5, 8} {
		p := &media.BGRA{W: w, H: 3, Stride: w*4 + 12, Pix: make([]byte, (w*4+12)*3)}
		for i := range p.Pix {
			if i%p.Stride >= w*4 || i%p.Stride%4 == 3 {
				p.Pix[i] = 255 // the padding and the fourth byte are no colour
			}
		}
		if !allBlack(p) {
			t.Fatalf("width %d: black is not black", w)
		}
		for y := 0; y < p.H; y++ {
			for i := 0; i < w*4; i++ {
				if i%4 == 3 {
					continue
				}
				p.Pix[y*p.Stride+i] = 1
				if allBlack(p) {
					t.Fatalf("width %d: byte %d of row %d was not seen", w, i, y)
				}
				p.Pix[y*p.Stride+i] = 0
			}
		}
	}
}
