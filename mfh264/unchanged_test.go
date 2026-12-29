// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"bytes"
	"crypto/md5"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// units cuts an Annex B file into access units: every one of our pictures is one slice or begins at macroblock 0.
func units(b []byte) (out [][]byte) {
	start, seen := 0, false
	eachNAL(b, func(from, to int) {
		sc := from - 3
		if sc > 0 && b[sc-1] == 0 {
			sc--
		}
		t := b[from] & 31
		first := (t == 1 || t == 5) && b[from+1]&0x80 != 0
		if seen && (t >= 6 && t <= 9 || first) {
			out = append(out, b[start:sc])
			start, seen = sc, false
		}
		if t == 1 || t == 5 {
			seen = true
		}
	})
	return append(out, b[start:])
}

// decode: the MD5 of every picture as ffmpeg decodes it. Any complaint of the decoder fails the test.
func decode(t *testing.T, stream []byte) (sums []string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.h264")
	if err := os.WriteFile(p, stream, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, bad bytes.Buffer
	c := exec.Command("ffmpeg", "-v", "warning", "-threads", "1", "-err_detect", "explode", "-f", "h264", "-i", p, "-fps_mode", "passthrough", "-f", "framemd5", "-")
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil || bad.Len() > 0 {
		t.Fatalf("the decoder complains: %v %.600s", err, bad.String())
	}
	for _, l := range bytes.Split(out.Bytes(), []byte("\n")) {
		if len(l) > 0 && l[0] != '#' {
			f := bytes.Split(l, []byte(","))
			sums = append(sums, string(bytes.TrimSpace(f[len(f)-1])))
		}
	}
	return sums
}

// Streams of Windows' own encoder: PL_H264 names files, separated by ':'. Pictures that say "nothing changed"
// are put in at random places, many in a row too, so that frame_num wraps. Every picture of the encoder must
// decode to the same bytes as before, and every one put in to those of the picture before it.
func TestPicturesPutInChangeNothing(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("no ffmpeg")
	}
	files := filepath.SplitList(os.Getenv("PL_H264"))
	if len(files) == 0 {
		t.Skip("PL_H264 names no stream")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		aus := units(b)
		want := decode(t, b)
		if len(want) != len(aus) {
			t.Fatalf("%s: %d units, %d pictures", f, len(aus), len(want))
		}
		var n unchanged
		var out []byte
		var expect []string
		rnd := rand.New(rand.NewSource(3))
		put := 0
		for i, au := range aus {
			fixed, broken := n.fix(append([]byte(nil), au...))
			if broken || n.why != "" {
				t.Fatalf("%s: unit %d: broken %v, %q", f, i, broken, n.why)
			}
			if put == 0 && !bytes.Equal(fixed, au) {
				t.Fatalf("%s: unit %d was changed with nothing put in", f, i)
			}
			out = append(out, fixed...)
			expect = append(expect, want[i])
			k := 0
			if rnd.Intn(3) == 0 {
				k = 1 + rnd.Intn(4)
			}
			if i == 5 {
				k = 700
			}
			for ; k > 0; k-- {
				p := n.picture()
				if p == nil || len(p) > 40 {
					t.Fatalf("%s: after unit %d: % x", f, i, p)
				}
				put++
				out = append(out, p...)
				expect = append(expect, want[i])
			}
		}
		if d := os.Getenv("PL_H264_OUT"); d != "" { // for a look with other decoders
			_ = os.WriteFile(filepath.Join(d, filepath.Base(f)), out, 0o600)
		}
		got := decode(t, out)
		if len(got) != len(expect) {
			t.Fatalf("%s: %d pictures, want %d", f, len(got), len(expect))
		}
		for i := range got {
			if got[i] != expect[i] {
				t.Fatalf("%s: picture %d of %d is another one", f, i, len(got))
			}
		}
		t.Logf("%s: %d pictures of the encoder and %d put in, all as they must be", filepath.Base(f), len(aus), put)
	}
}

// stream builds parameter sets and slices, for what no real stream has.
func testSet(profile, poc, refs, cabac uint32) []byte {
	w := bitWriter{}
	w.u(0x67, 8)
	w.u(profile, 8)
	w.u(0xc028, 16)
	w.ue(0)
	w.ue(5)
	w.ue(poc)
	w.ue(refs)
	w.u(0, 1)
	w.ue(119)
	w.ue(67)
	w.u(1, 1)
	w.u(5, 4)
	p := bitWriter{}
	p.u(0x68, 8)
	p.ue(0)
	p.ue(0)
	p.u(cabac, 1)
	p.u(0, 1)
	p.ue(0)
	p.ue(0)
	p.ue(0)
	p.u(0, 3)
	p.ue(0)
	p.ue(0)
	p.ue(0)
	p.u(4, 3)
	p.u(1, 1)
	return escape(append(escape([]byte{0, 0, 0, 1}, w.b), 0, 0, 0, 1), p.b)
}

func testSlice(typ, fn uint32, flags ...uint32) []byte {
	w := bitWriter{}
	w.u(3<<5|typ, 8)
	w.ue(0)
	if typ == nalIDR {
		w.ue(7)
	} else {
		w.ue(5)
	}
	w.ue(0)
	w.u(fn, 9)
	for _, f := range flags {
		w.u(f, 1)
	}
	w.u(0, 32) // zeros: emulation bytes are needed
	w.u(0xffffff, 24)
	return escape([]byte{0, 0, 0, 1}, w.b)
}

func TestWhatAStreamMustBeForIt(t *testing.T) {
	key := func(set []byte) []byte { return append(append([]byte(nil), set...), testSlice(nalIDR, 0)...) }
	for name, set := range map[string][]byte{"main profile": testSet(77, 2, 1, 0), "order type 0": testSet(66, 0, 1, 0),
		"two references": testSet(66, 2, 2, 0), "cabac": testSet(66, 2, 1, 1)} {
		var n unchanged
		n.fix(key(set))
		if n.why == "" || n.picture() != nil {
			t.Errorf("%s: a picture was made", name)
		}
	}
	var n unchanged
	if n.picture() != nil {
		t.Error("a picture before the first one")
	}
	n.fix(testSlice(nalSlice, 1, 0, 0, 0))
	if n.why == "" || n.picture() != nil {
		t.Error("a picture without parameter sets")
	}
	good := testSet(66, 2, 1, 0)
	for name, flags := range map[string][]uint32{"references counted": {1, 0, 1, 0, 0, 0}, "ordered": {0, 1, 0}, "marked": {0, 0, 1}} {
		n = unchanged{}
		n.fix(key(good))
		if n.picture() == nil {
			t.Fatalf("no picture after a good key frame: %s", n.why)
		}
		if _, broken := n.fix(testSlice(nalSlice, 1, flags...)); !broken || n.picture() != nil {
			t.Errorf("%s: broken %v, why %q", name, broken, n.why)
		}
		if _, broken := n.fix(testSlice(nalSlice, 2, flags...)); broken {
			t.Errorf("%s: a second key frame is asked for", name)
		}
	}
	// the numbers: 0, two put in (1, 2), the encoder's 1 becomes 3; a key frame begins anew
	n = unchanged{}
	n.fix(key(good))
	n.picture()
	n.picture()
	in := testSlice(nalSlice, 1, 0, 0, 0)
	out, _ := n.fix(in)
	if n.last != 3 || !bytes.Equal(unescape(out, 0)[7:], unescape(in, 0)[7:]) {
		t.Fatalf("frame_num %d\n% x\n% x", n.last, in, out)
	}
	if n.fix(key(good)); n.last != 0 || n.shift != 0 {
		t.Fatal("a key frame does not begin anew")
	}
	if out, _ = n.fix(in); !bytes.Equal(out, in) {
		t.Fatal("changed after a key frame, with nothing put in")
	}
}

func TestEscapeAndBack(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		b := make([]byte, 1+r.Intn(60))
		for j := range b {
			b[j] = byte(r.Intn(5))
		}
		b[len(b)-1] = 0x80
		e := escape(nil, b)
		if md5.Sum(unescape(e, 0)) != md5.Sum(b) || bytes.Contains(e, []byte{0, 0, 1}) || bytes.Contains(e, []byte{0, 0, 0}) {
			t.Fatal(fmt.Sprintf("% x -> % x", b, e))
		}
	}
}
