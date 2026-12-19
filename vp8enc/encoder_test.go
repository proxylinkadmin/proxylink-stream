// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package vp8enc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	xvp8 "golang.org/x/image/vp8"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// ---- a boolean decoder of our own (RFC 6386 section 7.3), for test 1 ----

type boolDec struct {
	buf      []byte
	pos      int
	value    uint32
	rng      uint32
	bitCount int
}

func newBoolDec(b []byte) *boolDec {
	d := &boolDec{buf: b, rng: 255}
	for i := 0; i < 2; i++ {
		d.value = d.value<<8 | uint32(d.next())
	}
	return d
}
func (d *boolDec) next() byte {
	if d.pos < len(d.buf) {
		d.pos++
		return d.buf[d.pos-1]
	}
	return 0
}
func (d *boolDec) get(prob uint8) bool {
	split := 1 + (((d.rng - 1) * uint32(prob)) >> 8)
	big := split << 8
	var bit bool
	if d.value >= big {
		bit = true
		d.rng -= split
		d.value -= big
	} else {
		d.rng = split
	}
	for d.rng < 128 {
		d.value <<= 1
		d.rng <<= 1
		d.bitCount++
		if d.bitCount == 8 {
			d.bitCount = 0
			d.value |= uint32(d.next())
		}
	}
	return bit
}

func TestBoolEncoderRoundTrip(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		n := 20000
		probs := make([]uint8, n)
		bits := make([]bool, n)
		var e boolEnc
		e.reset()
		for i := 0; i < n; i++ {
			p := uint8(1 + r.Intn(255))
			if seed%4 == 0 { // extreme probabilities provoke long carries
				p = []uint8{1, 255, 254, 2, 128}[r.Intn(5)]
			}
			// draw the bit with roughly the stated probability
			b := r.Intn(256) >= int(p)
			if seed%5 == 0 {
				b = r.Intn(2) == 1
			}
			probs[i], bits[i] = p, b
			e.put(p, b)
		}
		e.flush()
		d := newBoolDec(e.buf)
		for i := 0; i < n; i++ {
			if got := d.get(probs[i]); got != bits[i] {
				t.Fatalf("seed %d: bit %d read %v, written %v", seed, i, got, bits[i])
			}
		}
	}
}

func TestTransformsInvert(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for it := 0; it < 2000; it++ {
		var res, c [16]int32
		var pred, out [16]byte
		for i := range res {
			pred[i] = byte(r.Intn(256))
			res[i] = int32(r.Intn(256)) - int32(pred[i])
		}
		fdct4(&res, &c)
		idctAdd(&c, pred[:], 0, 4, out[:], 0, 4)
		for i := range res {
			want := int32(pred[i]) + res[i]
			if d := int32(out[i]) - want; d < -2 || d > 2 {
				t.Fatalf("dct round trip off by %d", d)
			}
		}
		var in, w, back [16]int32
		for i := range in {
			in[i] = int32(r.Intn(4001)) - 2000
		}
		fwht4(&in, &w)
		iwht4(&w, &back)
		for i := range in {
			if d := back[i] - in[i]; d < -2 || d > 2 {
				t.Fatalf("wht round trip off by %d", d)
			}
		}
	}
}

// ---- synthetic pictures ----

type scene struct {
	w, h int
	r    *rand.Rand
	base *media.Frame
}

func newScene(w, h int, seed int64) *scene {
	s := &scene{w: w, h: h, r: rand.New(rand.NewSource(seed))}
	f := media.NewFrame(w, h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := 40 + (x*150)/w + (y*40)/h
			if (x/7+y/11)%9 == 0 { // "text": sharp dark marks
				v = 20
			}
			if x > w/2 && y > h/2 && (x/3)%2 == 0 { // fine stripes
				v = 230
			}
			f.Y[y*f.StrideY+x] = byte(v)
		}
	}
	for y := 0; y < h/2; y++ {
		for x := 0; x < w/2; x++ {
			f.U[y*f.StrideC+x] = byte(100 + (x*60)/(w/2))
			f.V[y*f.StrideC+x] = byte(160 - (y*60)/(h/2))
		}
	}
	s.base = f
	return s
}

func cloneFrame(f *media.Frame) *media.Frame {
	g := *f
	g.Y = append([]byte(nil), f.Y...)
	g.U = append([]byte(nil), f.U...)
	g.V = append([]byte(nil), f.V...)
	return &g
}

// frame n of the scene: kind 0 static, 1 a box moving and a clock strip,
// 2 everything changes (noise on a drifting gradient), 3 scrolling, 4 a
// smooth drifting gradient.
func (s *scene) frame(n, kind int) *media.Frame {
	f := cloneFrame(s.base)
	if kind == 0 {
		return f
	}
	if kind == 1 {
		bx, by := (n*5)%(s.w-40), (n*3)%(s.h-40)
		for y := by; y < by+36 && y < s.h; y++ {
			for x := bx; x < bx+36 && x < s.w; x++ {
				f.Y[y*f.StrideY+x] = byte(255 - (x+y+n)%64)
			}
		}
		for y := by / 2; y < by/2+18 && y < s.h/2; y++ {
			for x := bx / 2; x < bx/2+18 && x < s.w/2; x++ {
				f.U[y*f.StrideC+x] = 60
				f.V[y*f.StrideC+x] = 200
			}
		}
		for y := 0; y < 32 && y < s.h; y++ { // a clock strip: blocks flip
			for x := 0; x < s.w && x < 504; x++ {
				if ((x/12)+n*(1+(x/12)%3))%2 == 0 {
					f.Y[y*f.StrideY+x] = 235
				} else {
					f.Y[y*f.StrideY+x] = 16
				}
			}
		}
		return f
	}
	if kind == 3 { // the whole picture scrolls up by two lines a frame
		for y := 0; y < s.h; y++ {
			sy := (y + 2*n) % s.h
			copy(f.Y[y*f.StrideY:y*f.StrideY+s.w], s.base.Y[sy*f.StrideY:])
		}
		return f
	}
	if kind == 4 { // everything changes, smoothly: a drifting gradient
		for y := 0; y < s.h; y++ {
			row := f.Y[y*f.StrideY : y*f.StrideY+s.w]
			for x := range row {
				row[x] = byte(30 + ((x+y)/8+n*3)%190)
			}
		}
		return f
	}
	for y := 0; y < s.h; y++ {
		row := f.Y[y*f.StrideY : y*f.StrideY+s.w]
		for x := range row {
			row[x] = byte((x+y+n*4)%200 + s.r.Intn(24))
		}
	}
	for y := 0; y < s.h/2; y++ {
		for x := 0; x < s.w/2; x++ {
			f.U[y*f.StrideC+x] = byte(90 + (x+n*2)%80)
			f.V[y*f.StrideC+x] = byte(90 + (y+n)%80)
		}
	}
	return f
}

func psnrY(a, b *media.Frame) float64 {
	var se float64
	for y := 0; y < a.H; y++ {
		for x := 0; x < a.W; x++ {
			d := float64(a.Y[y*a.StrideY+x]) - float64(b.Y[y*b.StrideY+x])
			se += d * d
		}
	}
	if se == 0 {
		return 99
	}
	return 10 * math.Log10(255*255*float64(a.W*a.H)/se)
}

func packed(f *media.Frame) []byte {
	out := make([]byte, 0, f.W*f.H*3/2)
	for y := 0; y < f.H; y++ {
		out = append(out, f.Y[y*f.StrideY:y*f.StrideY+f.W]...)
	}
	for y := 0; y < f.H/2; y++ {
		out = append(out, f.U[y*f.StrideC:y*f.StrideC+f.W/2]...)
	}
	for y := 0; y < f.H/2; y++ {
		out = append(out, f.V[y*f.StrideC:y*f.StrideC+f.W/2]...)
	}
	return out
}

func mustNew(t testing.TB, cfg media.EncoderConfig) *Encoder {
	t.Helper()
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// ---- test 2: key frames against golang.org/x/image/vp8 ----

func TestKeyFramesDecodeWithXImage(t *testing.T) {
	for _, sz := range [][2]int{{320, 180}, {176, 144}, {64, 64}, {1918, 1078}, {34, 18}} {
		for _, bitrate := range []int{200_000, 3_000_000} {
			w, h := sz[0], sz[1]
			s := newScene(w, h, 3)
			e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: bitrate})
			for n, kind := range []int{1, 2, 0} {
				e.RequestKeyFrame()
				ef, err := e.Encode(s.frame(n, kind))
				if err != nil || ef == nil || !ef.Key {
					t.Fatalf("%dx%d: no key frame: %v", w, h, err)
				}
				d := xvp8.NewDecoder()
				d.Init(bytes.NewReader(ef.Data), len(ef.Data))
				fh, err := d.DecodeFrameHeader()
				if err != nil {
					t.Fatalf("%dx%d header: %v", w, h, err)
				}
				if fh.Width != w || fh.Height != h || !fh.KeyFrame {
					t.Fatalf("header says %dx%d key=%v", fh.Width, fh.Height, fh.KeyFrame)
				}
				img, err := d.DecodeFrame()
				if err != nil {
					t.Fatalf("%dx%d decode: %v", w, h, err)
				}
				rec := e.Recon()
				for y := 0; y < h; y++ {
					if !bytes.Equal(img.Y[y*img.YStride:y*img.YStride+w], rec.Y[y*w:(y+1)*w]) {
						t.Fatalf("%dx%d q=%d kind=%d: luma row %d differs from the encoder's reconstruction", w, h, e.LastQ(), kind, y)
					}
				}
				for y := 0; y < h/2; y++ {
					if !bytes.Equal(img.Cb[y*img.CStride:y*img.CStride+w/2], rec.U[y*(w/2):(y+1)*(w/2)]) ||
						!bytes.Equal(img.Cr[y*img.CStride:y*img.CStride+w/2], rec.V[y*(w/2):(y+1)*(w/2)]) {
						t.Fatalf("%dx%d: chroma row %d differs", w, h, y)
					}
				}
			}
		}
	}
}

// ---- IVF and ffmpeg ----

func writeIVF(t testing.TB, path string, w, h, fps int, frames [][]byte) {
	t.Helper()
	var b bytes.Buffer
	hdr := make([]byte, 32)
	copy(hdr, "DKIF")
	binary.LittleEndian.PutUint16(hdr[6:], 32)
	copy(hdr[8:], "VP80")
	binary.LittleEndian.PutUint16(hdr[12:], uint16(w))
	binary.LittleEndian.PutUint16(hdr[14:], uint16(h))
	binary.LittleEndian.PutUint32(hdr[16:], uint32(fps))
	binary.LittleEndian.PutUint32(hdr[20:], 1)
	binary.LittleEndian.PutUint32(hdr[24:], uint32(len(frames)))
	b.Write(hdr)
	for i, f := range frames {
		fh := make([]byte, 12)
		binary.LittleEndian.PutUint32(fh, uint32(len(f)))
		binary.LittleEndian.PutUint64(fh[4:], uint64(i))
		b.Write(fh)
		b.Write(f)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

const ffmpegPath = "/usr/bin/ffmpeg"

func haveFFmpeg() bool { _, err := os.Stat(ffmpegPath); return err == nil }

// ffmpegDecode decodes the IVF with the named decoder to packed yuv420p.
func ffmpegDecode(t testing.TB, decoder, ivf string) []byte {
	t.Helper()
	out := ivf + "." + decoder + ".yuv"
	cmd := exec.Command(ffmpegPath, "-nostdin", "-v", "error", "-threads", "1", "-c:v", decoder, "-i", ivf,
		"-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt", "yuv420p", "-y", out)
	if msg, err := cmd.CombinedOutput(); err != nil || len(bytes.TrimSpace(msg)) != 0 {
		t.Fatalf("ffmpeg (%s): %v: %s", decoder, err, msg)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkAgainstFFmpeg is the proof of the bitstream: both of ffmpeg's VP8
// decoders must give, byte for byte, the encoder's own reconstruction of
// every frame.
func checkAgainstFFmpeg(t *testing.T, w, h int, frames [][]byte, recons [][]byte) {
	t.Helper()
	ivf := filepath.Join(t.TempDir(), "s.ivf")
	writeIVF(t, ivf, w, h, 30, frames)
	sz := w * h * 3 / 2
	for _, dec := range []string{"vp8", "libvpx"} {
		got := ffmpegDecode(t, dec, ivf)
		if len(got) != sz*len(frames) {
			t.Fatalf("%s gave %d bytes, want %d frames of %d", dec, len(got), len(frames), sz)
		}
		for i := range frames {
			if !bytes.Equal(got[i*sz:(i+1)*sz], recons[i]) {
				g, r := got[i*sz:(i+1)*sz], recons[i]
				first := 0
				for first < sz && g[first] == r[first] {
					first++
				}
				where := fmt.Sprintf("luma x=%d y=%d", first%w, first/w)
				if first >= w*h {
					where = fmt.Sprintf("chroma byte %d", first-w*h)
				}
				t.Fatalf("%s: frame %d (%d bytes, key=%v) differs from the encoder's reconstruction, first at %s",
					dec, i, len(frames[i]), frames[i][0]&1 == 0, where)
			}
		}
	}
}

// ---- test 3: the sequence ----

func runSequence(t *testing.T, w, h, workers, refresh int) {
	s := newScene(w, h, 11)
	e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: 600_000, RefreshPeriod: refresh, KeyMaxBytes: 60_000})
	e.SetWorkers(workers)
	var frames, recons [][]byte
	keys, skippedMBFrames, bandFrames := 0, 0, 0
	for n := 0; n < 34; n++ {
		kind := 1
		switch {
		case n >= 8 && n < 12:
			kind = 0 // static: skipped macroblocks and refinement
		case n >= 20 && n < 26:
			kind = 2 // everything changes
		}
		if n == 15 {
			e.RequestKeyFrame()
		}
		if n == 22 {
			e.SetBitrate(150_000)
		}
		if n == 28 {
			e.SetBitrate(2_000_000)
		}
		ef, err := e.Encode(s.frame(n, kind))
		if err != nil {
			t.Fatal(err)
		}
		if ef == nil {
			continue // dropped by rate control
		}
		if ef.Key {
			keys++
		} else {
			sk, in := 0, 0
			for i := range e.mbs {
				if e.mbs[i].nz == 0 {
					sk++
				}
				if e.mbs[i].intra {
					in++
				}
			}
			if sk > 0 {
				skippedMBFrames++
			}
			if in > 0 {
				bandFrames++
			}
		}
		frames = append(frames, ef.Data)
		recons = append(recons, packed(e.Recon()))
	}
	if keys != 2 {
		t.Fatalf("want 2 key frames (first, requested), got %d", keys)
	}
	if skippedMBFrames == 0 {
		t.Fatal("no frame had a skipped macroblock")
	}
	if refresh > 0 && bandFrames == 0 {
		t.Fatal("no frame had an intra band")
	}
	if len(frames) < 25 {
		t.Fatalf("only %d of 34 frames were coded", len(frames))
	}
	checkAgainstFFmpeg(t, w, h, frames, recons)
}

func TestSequenceBitExactWithFFmpeg(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg: the inter-frame bitstream is NOT verified in this run")
	}
	t.Run("320x180 serial refresh", func(t *testing.T) { runSequence(t, 320, 180, 1, 10) })
	t.Run("640x360 4 workers refresh", func(t *testing.T) { runSequence(t, 640, 360, 4, 12) })
	t.Run("320x180 no refresh", func(t *testing.T) { runSequence(t, 320, 180, 3, 0) })
}

// The output must not depend on the number of goroutines.
func TestWorkersDoNotChangeTheOutput(t *testing.T) {
	var ref [][]byte
	for _, workers := range []int{1, 2, 4, 8} {
		s := newScene(640, 360, 5)
		e := mustNew(t, media.EncoderConfig{W: 640, H: 360, FPS: 30, BitrateBps: 800_000, RefreshPeriod: 8})
		e.SetWorkers(workers)
		var got [][]byte
		for n := 0; n < 12; n++ {
			ef, err := e.Encode(s.frame(n, 1+n%2))
			if err != nil {
				t.Fatal(err)
			}
			if ef == nil {
				got = append(got, nil)
				continue
			}
			got = append(got, ef.Data)
		}
		if ref == nil {
			ref = got
			continue
		}
		for i := range ref {
			if !bytes.Equal(ref[i], got[i]) {
				t.Fatalf("frame %d differs with %d workers", i, workers)
			}
		}
	}
}

// ---- test 7: sizes ----

func TestOddSizesThroughFFmpeg(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg")
	}
	for _, sz := range [][2]int{{1918, 1078}, {1920, 1080}, {320, 180}, {18, 34}, {1280, 720}} {
		w, h := sz[0], sz[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			s := newScene(w, h, 2)
			e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: 2_500_000, RefreshPeriod: 6, KeyMaxBytes: 80_000})
			var frames, recons [][]byte
			for n := 0; n < 8; n++ {
				kind := 1
				if n == 5 {
					kind = 2
				}
				ef, err := e.Encode(s.frame(n, kind))
				if err != nil {
					t.Fatal(err)
				}
				if ef == nil {
					continue
				}
				frames = append(frames, ef.Data)
				recons = append(recons, packed(e.Recon()))
			}
			checkAgainstFFmpeg(t, w, h, frames, recons)
		})
	}
}

// ---- test 4: the key frame cap ----

func TestKeyMaxBytes(t *testing.T) {
	s := newScene(1280, 720, 4)
	for _, capBytes := range []int{12_000, 30_000, 120_000} {
		e := mustNew(t, media.EncoderConfig{W: 1280, H: 720, FPS: 30, BitrateBps: 2_000_000, KeyMaxBytes: capBytes})
		for n, kind := range []int{1, 1, 2, 0} {
			e.RequestKeyFrame()
			ef, err := e.Encode(s.frame(n, kind))
			if err != nil || ef == nil || !ef.Key {
				t.Fatalf("no key frame: %v", err)
			}
			if len(ef.Data) > capBytes && !e.LastKeyOverCap() {
				t.Fatalf("cap %d: key frame of %d bytes at q=%d and LastKeyOverCap is false", capBytes, len(ef.Data), e.LastQ())
			}
			if e.LastKeyOverCap() && e.LastQ() != 127 {
				t.Fatalf("over the cap at q=%d, not the coarsest", e.LastQ())
			}
			t.Logf("cap %6d kind %d: %6d bytes at q=%3d overCap=%v", capBytes, kind, len(ef.Data), e.LastQ(), e.LastKeyOverCap())
		}
	}
	// A cap nothing can meet is reported, not hidden.
	e := mustNew(t, media.EncoderConfig{W: 1280, H: 720, FPS: 30, BitrateBps: 2_000_000, KeyMaxBytes: 300})
	ef, _ := e.Encode(s.frame(0, 2))
	if ef == nil || !e.LastKeyOverCap() || len(ef.Data) <= 300 {
		t.Fatalf("impossible cap: overCap=%v", e.LastKeyOverCap())
	}
}

// ---- test 5: a static picture gets better and then costs nothing ----

func TestStaticPictureRefinesThenGoesQuiet(t *testing.T) {
	w, h := 1280, 720
	s := newScene(w, h, 9)
	src := s.frame(0, 0)
	e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: 1_500_000, KeyMaxBytes: 20_000})
	ef, err := e.Encode(src)
	if err != nil || ef == nil {
		t.Fatal(err)
	}
	first := psnrY(src, e.Recon())
	prev := first
	target := 1_500_000 / 30 / 8
	var sizes []int
	quietAt := -1
	for n := 1; n <= 240; n++ {
		ef, err := e.Encode(src)
		if err != nil {
			t.Fatal(err)
		}
		if ef == nil {
			continue
		}
		if ef.Key {
			t.Fatal("unasked key frame")
		}
		sizes = append(sizes, len(ef.Data))
		if len(ef.Data) > target*4 {
			t.Fatalf("frame %d of a static picture is %d bytes (budget %d a frame)", n, len(ef.Data), target)
		}
		p := psnrY(src, e.Recon())
		if p < prev-0.05 {
			t.Fatalf("frame %d: quality fell from %.2f to %.2f dB on a static picture", n, prev, p)
		}
		prev = p
		if len(ef.Data) < 200 && quietAt < 0 {
			quietAt = n
		}
		if quietAt >= 0 && len(ef.Data) >= 200 {
			t.Fatalf("frame %d: %d bytes after the picture had gone quiet at frame %d", n, len(ef.Data), quietAt)
		}
	}
	t.Logf("key frame %d bytes %.1f dB; after refinement %.1f dB; quiet (under 200 bytes a frame) from frame %d; last frame %d bytes",
		len(ef.Data), first, prev, quietAt, sizes[len(sizes)-1])
	if prev < first+6 {
		t.Fatalf("quality rose only from %.1f to %.1f dB", first, prev)
	}
	if quietAt < 0 {
		t.Fatal("the static picture never went quiet")
	}
}

// ---- test 6: the rate ----

func TestRateLandsNearTarget(t *testing.T) {
	for _, kind := range []int{1, 2} {
		w, h := 640, 360
		s := newScene(w, h, 6)
		const rate = 1_500_000
		e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: rate, KeyMaxBytes: 40_000})
		bytesAfter, coded := 0, 0
		for n := 0; n < 150; n++ {
			ef, err := e.Encode(s.frame(n, kind))
			if err != nil {
				t.Fatal(err)
			}
			if n >= 30 && ef != nil {
				bytesAfter += len(ef.Data)
				coded++
			}
		}
		got := float64(bytesAfter*8) / 4.0
		t.Logf("kind %d: %.0f bit/s over seconds 2 to 5 (target %d), %d of 120 frames coded, last q=%d", kind, got, rate, coded, e.LastQ())
		if kind == 2 && (got < rate*0.75 || got > rate*1.25) {
			t.Fatalf("rate %.0f is not within 25%% of %d", got, rate)
		}
		if got > rate*1.25 {
			t.Fatalf("rate %.0f is over the target %d by more than 25%%", got, rate)
		}
	}
}

func TestRefreshBandCoversTheWidth(t *testing.T) {
	w, h := 320, 180
	s := newScene(w, h, 1)
	const N = 7
	e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: 500_000, RefreshPeriod: N})
	if _, err := e.Encode(s.frame(0, 0)); err != nil {
		t.Fatal(err)
	}
	seen := make([]int, e.mbw)
	for n := 1; n <= 2*N; n++ {
		ef, err := e.Encode(s.frame(0, 0))
		if err != nil || ef == nil || ef.Key {
			t.Fatalf("frame %d: %v", n, err)
		}
		for x := 0; x < e.mbw; x++ {
			all := true
			for r := 0; r < e.mbh; r++ {
				all = all && e.mbs[r*e.mbw+x].intra
			}
			if all {
				seen[x]++
			}
		}
	}
	for x, c := range seen {
		if c != 2 {
			t.Fatalf("column %d was renewed %d times in two periods", x, c)
		}
	}
}

func TestRejectsWrongInput(t *testing.T) {
	if _, err := New(media.EncoderConfig{W: 321, H: 180, BitrateBps: 1}); err == nil {
		t.Fatal("odd width accepted")
	}
	e := mustNew(t, media.EncoderConfig{W: 320, H: 180, FPS: 30, BitrateBps: 100_000})
	if _, err := e.Encode(media.NewFrame(640, 360)); err == nil {
		t.Fatal("wrong size accepted")
	}
	var _ media.Encoder = e
}

// ---- extra: how far behind libvpx is it? (logged, never asserted) ----

func TestCompareWithLibvpx(t *testing.T) {
	if !haveFFmpeg() {
		t.Skip("no /usr/bin/ffmpeg")
	}
	if testing.Short() {
		t.Skip("short")
	}
	w, h, frames := 640, 360, 90
	sz := w * h * 3 / 2
	for _, c := range []struct {
		name string
		kind int
		rate int
	}{{"moving box and clock strip", 1, 300_000}, {"scrolling page", 3, 800_000}, {"noise everywhere", 2, 1_500_000}, {"smooth drift everywhere", 4, 800_000}} {
		s := newScene(w, h, 21)
		dir := t.TempDir()
		var raw bytes.Buffer
		srcs := make([]*media.Frame, frames)
		for n := range srcs {
			srcs[n] = s.frame(n, c.kind)
			raw.Write(packed(srcs[n]))
		}
		e := mustNew(t, media.EncoderConfig{W: w, H: h, FPS: 30, BitrateBps: c.rate, KeyMaxBytes: c.rate / 8 / 2})
		var bytesOurs, coded int
		var psnrOurs float64
		for n := range srcs {
			ef, err := e.Encode(srcs[n])
			if err != nil {
				t.Fatal(err)
			}
			if ef != nil {
				bytesOurs += len(ef.Data)
				coded++
			}
			psnrOurs += psnrY(srcs[n], e.Recon()) // what a viewer has on screen for this picture
		}
		in := filepath.Join(dir, "in.yuv")
		if err := os.WriteFile(in, raw.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		ivf := filepath.Join(dir, "ref.ivf")
		k := fmt.Sprintf("%dk", c.rate/1000)
		cmd := exec.Command(ffmpegPath, "-nostdin", "-v", "error", "-f", "rawvideo", "-pix_fmt", "yuv420p", "-s", fmt.Sprintf("%dx%d", w, h), "-r", "30", "-i", in,
			"-c:v", "libvpx", "-deadline", "realtime", "-cpu-used", "8", "-lag-in-frames", "0", "-error-resilient", "1", "-g", "100000",
			"-b:v", k, "-minrate", k, "-maxrate", k, "-bufsize", fmt.Sprintf("%dk", c.rate/2000), "-threads", "1", "-y", ivf)
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("libvpx encode: %v: %s", err, msg)
		}
		st, _ := os.Stat(ivf)
		dec := ffmpegDecode(t, "libvpx", ivf)
		n := len(dec) / sz
		var psnrRef float64
		for i := 0; i < n && i < frames; i++ {
			g := &media.Frame{W: w, H: h, StrideY: w, StrideC: w / 2, Y: dec[i*sz : i*sz+w*h]}
			psnrRef += psnrY(srcs[i], g)
		}
		t.Logf("%-28s target %4d kbit/s | vp8-go: %4.0f kbit/s, %2d of %d frames coded, luma PSNR %.1f dB | libvpx realtime cpu-used 8: %4.0f kbit/s, %d frames, %.1f dB",
			c.name, c.rate/1000, float64(bytesOurs*8)/3/1000, coded, frames, psnrOurs/float64(frames),
			float64(st.Size()*8)/3/1000, n, psnrRef/float64(n))
	}
}
