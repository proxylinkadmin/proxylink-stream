// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// ---------------------------------------------------------------- fakes

// fakeEnc stands for an encoder: each output is "<name>:<n>", key on the
// first picture and when asked.
type fakeEnc struct {
	name     string
	mu       sync.Mutex
	n        int
	key      bool
	bps      int
	closed   bool
	firstPix byte
}

func (e *fakeEnc) Codec() media.Codec { return media.H264 }
func (e *fakeEnc) Name() string       { return e.name }
func (e *fakeEnc) SetBitrate(b int)   { e.mu.Lock(); e.bps = b; e.mu.Unlock() }
func (e *fakeEnc) RequestKeyFrame()   { e.mu.Lock(); e.key = true; e.mu.Unlock() }
func (e *fakeEnc) Close() error       { e.mu.Lock(); e.closed = true; e.mu.Unlock(); return nil }
func (e *fakeEnc) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	k := e.n == 1 || e.key
	e.key = false
	e.firstPix = f.Y[0]
	return &media.EncodedFrame{Codec: media.H264, Data: []byte(fmt.Sprintf("%s:%d:%d", e.name, e.n, f.Y[0])), Key: k, Captured: f.Captured}, nil
}

// child behaviours, used in-process (pipeProc) and in a real process (TestMain)
const (
	modeOK         = "ok"
	modeCrashAt3   = "crash-at-3"  // output ends after 2 frames (a crash)
	modeHangAt3    = "hang-at-3"   // never answers the 3rd frame
	modeLieAt3     = "lie-at-3"    // answers the 3rd frame for another picture
	modeHugeAt3    = "huge-at-3"   // announces an output larger than MaxOut
	modeOpenFail   = "open-fail"   // the encoder cannot be opened
	modeOpenHang   = "open-hang"   // never answers Open
	modeCrashClose = "crash-close" // dies with a crash code at Close
	modeHangClose  = "hang-close"  // never exits after Close
)

// child runs one behaviour on r/w; exitCode is what a real process exits with.
func child(mode string, r io.Reader, w io.Writer, enc *fakeEnc, stopHang <-chan struct{}) (exitCode int) {
	switch mode {
	case modeOpenHang:
		<-stopHang
		return 0
	}
	open := func(cfg media.EncoderConfig, opt json.RawMessage) (media.Encoder, func() any, error) {
		if mode == modeOpenFail {
			return nil, nil, errors.New("no hardware encoder here")
		}
		return enc, func() any { return map[string]any{"frames": enc.n, "opt": string(opt)} }, nil
	}
	if mode == modeOK || mode == modeOpenFail {
		if err := Serve(r, w, open); err != nil {
			return 1
		}
		return 0
	}
	if mode == modeCrashClose || mode == modeHangClose {
		_ = Serve(r, w, open)
		if mode == modeHangClose {
			<-stopHang
			return 0
		}
		return int(int64(0xC0000005)) // a native exception code, as Windows reports it
	}
	// the misbehaving ones: serve frames 1 and 2 properly, then misbehave
	pr, pw := io.Pipe()
	go func() {
		// pass Open and two frames through, then stop
		var buf []byte
		n := 0
		for {
			t, p, nb, err := Read(r, buf, MsgOpen, MsgFrame, MsgClose)
			buf = nb
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			if t == MsgFrame {
				n++
				if n == 3 {
					switch mode {
					case modeCrashAt3:
						pw.Close()
						return
					case modeHangAt3:
						<-stopHang
						pw.Close()
						return
					case modeLieAt3, modeHugeAt3:
						fh, _, _ := ParseFrame(p)
						var hdr [OutHeaderLen]byte
						if mode == modeLieAt3 {
							OutHeader{Seq: fh.Seq + 7}.Put(hdr[:])
							_ = Write(w, MsgOut, hdr[:], []byte("x"))
						} else {
							b := []byte{MsgOut, 0, 0, 0, 0}
							putU32(b[1:], OutHeaderLen+MaxOut+1)
							_, _ = w.Write(b)
						}
						<-stopHang
						pw.Close()
						return
					}
				}
			}
			if err := Write(pw, t, p); err != nil {
				return
			}
		}
	}()
	_ = Serve(pr, w, open)
	return 0
}

// pipeProc runs a child behaviour in this process, over io.Pipe.
type pipeProc struct {
	inR    *io.PipeReader
	inW    *io.PipeWriter
	outR   *io.PipeReader
	outW   *io.PipeWriter
	done   chan struct{}
	code   int
	killed atomic.Bool
	stop   chan struct{}
	once   sync.Once
	enc    *fakeEnc
}

func startPipe(mode string) *pipeProc {
	p := &pipeProc{done: make(chan struct{}), stop: make(chan struct{}), enc: &fakeEnc{name: "child-hw"}}
	p.inR, p.inW = io.Pipe()
	p.outR, p.outW = io.Pipe()
	go func() {
		p.code = child(mode, p.inR, p.outW, p.enc, p.stop)
		p.outW.Close()
		close(p.done)
	}()
	return p
}

func (p *pipeProc) Pid() int              { return 4242 }
func (p *pipeProc) Stdin() io.WriteCloser { return p.inW }
func (p *pipeProc) Stdout() io.Reader     { return p.outR }
func (p *pipeProc) Kill() {
	p.once.Do(func() {
		p.killed.Store(true)
		close(p.stop)
		p.inR.CloseWithError(errors.New("killed"))
		p.outW.CloseWithError(errors.New("killed"))
	})
}
func (p *pipeProc) Wait() (int, error) {
	<-p.done
	if p.killed.Load() {
		return 1, nil
	}
	return p.code, nil
}

type rig struct {
	mu     sync.Mutex
	lines  []string
	procs  []*pipeProc
	spawns int
	soft   []*fakeEnc
}

func (g *rig) logf(f string, a ...any) {
	g.mu.Lock()
	g.lines = append(g.lines, fmt.Sprintf(f, a...))
	g.mu.Unlock()
}

func (g *rig) log() string { g.mu.Lock(); defer g.mu.Unlock(); return strings.Join(g.lines, "\n") }

func (g *rig) config(mode string, br *Breaker) Config {
	return Config{
		Spawn: func() (Proc, error) {
			p := startPipe(mode)
			g.mu.Lock()
			g.procs = append(g.procs, p)
			g.spawns++
			g.mu.Unlock()
			return p, nil
		},
		Opt: map[string]any{"SoftwareOnly": false},
		Fallback: func(c media.EncoderConfig) (media.Encoder, error) {
			e := &fakeEnc{name: "worker-sw", bps: c.BitrateBps}
			g.mu.Lock()
			g.soft = append(g.soft, e)
			g.mu.Unlock()
			return e, nil
		},
		Logf: g.logf, Breaker: br,
		OpenTimeout: 600 * time.Millisecond, FrameTimeout: 400 * time.Millisecond, CloseGrace: 300 * time.Millisecond,
	}
}

var cfg = media.EncoderConfig{W: 16, H: 8, FPS: 30, BitrateBps: 1_000_000}

func pic(v byte) *media.Frame {
	f := media.NewFrame(16, 8)
	for i := range f.Y {
		f.Y[i] = v
	}
	f.Captured = time.Unix(100, int64(v))
	return f
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ---------------------------------------------------------------- wire

func TestWireRefusesBeforeReadingPayload(t *testing.T) {
	var b bytes.Buffer
	b.Write([]byte{MsgOut})
	b.Write([]byte{0xff, 0xff, 0xff, 0x7f}) // 2 GB announced
	_, _, _, err := Read(&b, nil, MsgOut)
	if !errors.Is(err, ErrTooLong) {
		t.Fatalf("err = %v", err)
	}
	b.Reset()
	_ = Write(&b, MsgClose)
	if _, _, _, err := Read(&b, nil, MsgOut); !errors.Is(err, ErrUnknown) {
		t.Fatalf("a type not allowed here: %v", err)
	}
	b.Reset()
	b.Write([]byte{99, 0, 0, 0, 0})
	if _, _, _, err := Read(&b, nil, 99); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unknown type: %v", err)
	}
}

func TestWireFrameAndOut(t *testing.T) {
	f := pic(9)
	b := make([]byte, FrameHeaderLen+I420Size(16, 8))
	FrameHeader{Seq: 5, W: 16, H: 8, BitrateBps: 700, Key: true, CapturedNs: 123}.Put(b)
	packI420(b[FrameHeaderLen:], f)
	fh, planes, err := ParseFrame(b)
	if err != nil || fh.Seq != 5 || !fh.Key || fh.BitrateBps != 700 || fh.CapturedNs != 123 || planes[0] != 9 {
		t.Fatalf("%+v %v", fh, err)
	}
	if _, _, err := ParseFrame(b[:len(b)-1]); err == nil {
		t.Fatal("a short picture was taken")
	}
	bad := append([]byte(nil), b...)
	putU32(bad[4:], 15) // odd width
	if _, _, err := ParseFrame(bad); err == nil {
		t.Fatal("an odd width was taken")
	}
	var h [OutHeaderLen]byte
	OutHeader{Seq: 1, None: true}.Put(h[:])
	if _, _, err := ParseOut(append(h[:], 'x')); err == nil {
		t.Fatal("'none' with bytes was taken")
	}
	OutHeader{Seq: 1}.Put(h[:])
	if _, _, err := ParseOut(h[:]); err == nil {
		t.Fatal("an empty frame not marked none was taken")
	}
	h[4] = 0x80
	if _, _, err := ParseOut(h[:]); err == nil {
		t.Fatal("unknown flags were taken")
	}
}

// ---------------------------------------------------------------- client

func TestHappyPathEncodesInTheChild(t *testing.T) {
	g := &rig{}
	c, err := New(cfg, g.config(modeOK, nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "child-hw" {
		t.Fatalf("name %q", c.Name())
	}
	c.SetBitrate(800_000)
	for i := 1; i <= 40; i++ {
		if i == 10 {
			c.RequestKeyFrame()
		}
		ef, err := c.Encode(pic(byte(i)))
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("child-hw:%d:%d", i, i)
		if string(ef.Data) != want || ef.Key != (i == 1 || i == 10) || ef.Captured != time.Unix(100, int64(i)) {
			t.Fatalf("frame %d: %q key %v at %v\n%s", i, ef.Data, ef.Key, ef.Captured, g.log())
		}
	}
	p := g.procs[0]
	if p.enc.bps != 800_000 {
		t.Fatalf("bitrate in the child %d", p.enc.bps)
	}
	st := c.Stats()
	if !st.InChild || st.FellBack || st.Frames != 40 || !strings.Contains(string(st.ChildStats), `"frames"`) {
		t.Fatalf("%+v", st)
	}
	before := Exits.Clean.Load()
	t0 := time.Now()
	c.Close()
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Fatalf("Close waited %s", d)
	}
	waitFor(t, "a clean exit", func() bool { return Exits.Clean.Load() >= before+1 })
	if !p.enc.closed {
		t.Fatal("the child's encoder was not closed")
	}
	if _, err := c.Encode(pic(1)); err == nil {
		t.Fatal("Encode after Close")
	}
}

func checkFallsBack(t *testing.T, mode string) *rig {
	t.Helper()
	g := &rig{}
	br := &Breaker{}
	c, err := New(cfg, g.config(mode, br))
	if err != nil {
		t.Fatal(err)
	}
	c.SetBitrate(600_000)
	for i := 1; i <= 2; i++ {
		ef, err := c.Encode(pic(byte(i)))
		if err != nil || !strings.HasPrefix(string(ef.Data), "child-hw:") {
			t.Fatalf("frame %d: %v %v", i, ef, err)
		}
	}
	t0 := time.Now()
	ef, err := c.Encode(pic(3))
	if err != nil {
		t.Fatalf("the session saw the child's failure: %v", err)
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if string(ef.Data) != "worker-sw:1:3" || !ef.Key {
		t.Fatalf("the failed picture was not encoded by software, as a key frame: %q %v", ef.Data, ef.Key)
	}
	if c.Name() != "worker-sw" {
		t.Fatalf("name %q", c.Name())
	}
	if g.soft[0].bps != 600_000 {
		t.Fatalf("software began at %d bit/s, not the session's rate", g.soft[0].bps)
	}
	c.SetBitrate(500_000)
	c.RequestKeyFrame()
	ef, err = c.Encode(pic(4))
	if err != nil || string(ef.Data) != "worker-sw:2:4" || !ef.Key || g.soft[0].bps != 500_000 {
		t.Fatalf("after the fall back: %q %v %v bps %d", ef.Data, ef.Key, err, g.soft[0].bps)
	}
	st := c.Stats()
	if !st.FellBack || st.InChild {
		t.Fatalf("%+v", st)
	}
	waitFor(t, "the child killed", func() bool { return g.procs[0].killed.Load() || mode == modeCrashAt3 })
	if br.fails != 1 {
		t.Fatalf("breaker %d", br.fails)
	}
	c.Close()
	if !g.soft[0].closed {
		t.Fatal("software encoder not closed")
	}
	waitFor(t, "the kill logged", func() bool { return strings.Contains(g.log(), "killed (frame") })
	return g
}

func TestChildCrashMidSessionFallsBack(t *testing.T) { checkFallsBack(t, modeCrashAt3) }
func TestChildHangFallsBack(t *testing.T)            { checkFallsBack(t, modeHangAt3) }
func TestChildWrongAnswerFallsBack(t *testing.T)     { checkFallsBack(t, modeLieAt3) }
func TestChildHugeAnswerFallsBack(t *testing.T) {
	g := checkFallsBack(t, modeHugeAt3)
	if !strings.Contains(g.log(), "longer than its type allows") {
		t.Fatalf("log:\n%s", g.log())
	}
}

func TestOpenFailuresFallBack(t *testing.T) {
	for _, mode := range []string{modeOpenFail, modeOpenHang} {
		g := &rig{}
		br := &Breaker{}
		t0 := time.Now()
		c, err := New(cfg, g.config(mode, br))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("%s: open took %s", mode, d)
		}
		if c.Name() != "worker-sw" || !c.Stats().FellBack || br.fails != 1 {
			t.Fatalf("%s: %q %+v", mode, c.Name(), c.Stats())
		}
		ef, err := c.Encode(pic(1))
		if err != nil || string(ef.Data) != "worker-sw:1:1" {
			t.Fatalf("%s: %q %v", mode, ef.Data, err)
		}
		c.Close()
	}
}

func TestBreakerStopsTryingAfterThree(t *testing.T) {
	g := &rig{}
	br := &Breaker{}
	for i := 0; i < 3; i++ {
		c, err := New(cfg, g.config(modeOpenFail, br))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if g.spawns != 3 {
		t.Fatalf("spawns %d", g.spawns)
	}
	c, err := New(cfg, g.config(modeOK, br))
	if err != nil {
		t.Fatal(err)
	}
	if g.spawns != 3 || c.Name() != "worker-sw" {
		t.Fatalf("tried the child again: spawns %d, %q", g.spawns, c.Name())
	}
	if !strings.Contains(g.log(), "software only until the worker restarts") {
		t.Fatal(g.log())
	}
}

func TestCrashAfterCloseIsContainedAndNotCounted(t *testing.T) {
	g := &rig{}
	br := &Breaker{}
	for _, mode := range []string{modeCrashClose, modeHangClose, modeCrashClose, modeCrashClose} {
		crashed, killed := Exits.Crashed.Load(), Exits.Killed.Load()
		c, err := New(cfg, g.config(mode, br))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Encode(pic(1)); err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(t0); d > 50*time.Millisecond {
			t.Fatalf("Close waited %s for the child", d)
		}
		if mode == modeCrashClose {
			waitFor(t, "a contained crash", func() bool { return Exits.Crashed.Load() >= crashed+1 })
		} else {
			waitFor(t, "a kill after the grace", func() bool { return Exits.Killed.Load() >= killed+1 })
		}
	}
	if !br.Open() || br.fails != 0 {
		t.Fatalf("a crash after Close counted against the hardware encoder: %d", br.fails)
	}
	if g.spawns != 4 {
		t.Fatalf("spawns %d", g.spawns)
	}
	if !strings.Contains(g.log(), "nothing was lost") {
		t.Fatal(g.log())
	}
}

// ---------------------------------------------------------------- a real child process

const childEnv = "ENCHOST_TEST_CHILD"

func TestMain(m *testing.M) {
	if mode := os.Getenv(childEnv); mode != "" {
		fmt.Fprintln(os.Stderr, "child up:", mode)
		enc := &fakeEnc{name: "child-hw"}
		if mode == "real-crash-at-close" {
			_ = Serve(os.Stdin, os.Stdout, func(media.EncoderConfig, json.RawMessage) (media.Encoder, func() any, error) {
				return enc, nil, nil
			})
			fmt.Fprintln(os.Stderr, "CRASH: native exception 0xc0000005 (stand-in)")
			os.Exit(3)
		}
		if mode == "real-close-error" {
			// exactly what encoderHost does when the encoder's Close fails
			err := Serve(os.Stdin, os.Stdout, func(media.EncoderConfig, json.RawMessage) (media.Encoder, func() any, error) {
				return closeErr{enc}, nil, nil
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "ended:", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if mode == "real-vp8" {
			_ = Serve(os.Stdin, os.Stdout, func(media.EncoderConfig, json.RawMessage) (media.Encoder, func() any, error) {
				return vp8Enc{enc}, nil, nil
			})
			os.Exit(0)
		}
		if mode == "real-die-at-2" {
			n := 0
			_ = Serve(io.TeeReader(os.Stdin, io.Discard), os.Stdout, func(media.EncoderConfig, json.RawMessage) (media.Encoder, func() any, error) {
				return dieAt{fakeEnc: enc, n: &n}, nil, nil
			})
			os.Exit(0)
		}
		os.Exit(child(mode, os.Stdin, os.Stdout, enc, make(chan struct{})))
	}
	os.Exit(m.Run())
}

type closeErr struct{ *fakeEnc }

func (closeErr) Close() error { return errors.New("IMFShutdown::Shutdown: 0x80004005 (stand-in)") }

type vp8Enc struct{ *fakeEnc }

func (vp8Enc) Codec() media.Codec { return media.VP8 }

type dieAt struct {
	*fakeEnc
	n *int
}

func (d dieAt) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	if *d.n++; *d.n == 2 {
		os.Exit(7) // dies inside Encode, as a fault on a driver thread would
	}
	return d.fakeEnc.Encode(f)
}

func realSpawn(t *testing.T, mode string, logf func(string, ...any)) Spawn {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inner := ExecSpawn(exe, []string{"-test.run=^$"}, logf)
	return func() (Proc, error) {
		os.Setenv(childEnv, mode)
		defer os.Unsetenv(childEnv)
		return inner()
	}
}

func TestRealChildProcess(t *testing.T) {
	g := &rig{}
	c0 := g.config(modeOK, &Breaker{})
	c0.Spawn = realSpawn(t, modeOK, g.logf)
	c0.OpenTimeout, c0.FrameTimeout, c0.CloseGrace = 5*time.Second, 5*time.Second, 5*time.Second
	c, err := New(cfg, c0)
	if err != nil || c.Name() != "child-hw" {
		t.Fatalf("%v %q\n%s", err, c.Name(), g.log())
	}
	for i := 1; i <= 5; i++ {
		ef, err := c.Encode(pic(byte(i)))
		if err != nil || string(ef.Data) != fmt.Sprintf("child-hw:%d:%d", i, i) {
			t.Fatalf("%q %v", ef.Data, err)
		}
	}
	clean := Exits.Clean.Load()
	c.Close()
	waitFor(t, "the real child's clean exit", func() bool { return strings.Contains(g.log(), "after Close") })
	if !strings.Contains(g.log(), "exited cleanly after Close") || Exits.Clean.Load() < clean+1 {
		t.Fatal(g.log())
	}
	waitFor(t, "its stderr copied", func() bool { return strings.Contains(g.log(), ": child up: ok") })

	// a real child that dies inside its second Encode
	g2 := &rig{}
	c1 := g2.config(modeOK, &Breaker{})
	c1.Spawn = realSpawn(t, "real-die-at-2", g2.logf)
	c1.OpenTimeout, c1.FrameTimeout, c1.CloseGrace = 5*time.Second, 5*time.Second, 5*time.Second
	c, err = New(cfg, c1)
	if err != nil {
		t.Fatal(err)
	}
	if ef, err := c.Encode(pic(1)); err != nil || !strings.HasPrefix(string(ef.Data), "child-hw:") {
		t.Fatalf("%v %v", ef, err)
	}
	ef, err := c.Encode(pic(2))
	if err != nil || string(ef.Data) != "worker-sw:1:2" {
		t.Fatalf("after the child died: %q %v\n%s", ef.Data, err, g2.log())
	}
	c.Close()
	waitFor(t, "its exit code logged", func() bool { return strings.Contains(g2.log(), "exit code 0x7") })

	// a real child that crashes after Close
	g3 := &rig{}
	c2 := g3.config(modeOK, &Breaker{})
	c2.Spawn = realSpawn(t, "real-crash-at-close", g3.logf)
	c2.OpenTimeout, c2.FrameTimeout, c2.CloseGrace = 5*time.Second, 5*time.Second, 5*time.Second
	c, err = New(cfg, c2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encode(pic(1)); err != nil {
		t.Fatal(err)
	}
	crashed, other := Exits.Crashed.Load(), Exits.Other.Load()
	c.Close()
	// off Windows no process can exit with 0xC0000005: exit 3 stands in, and
	// the exit is said as a number, never as a crash
	waitFor(t, "the real child's end", func() bool { return Exits.Other.Load() >= other+1 })
	l := g3.log()
	if !strings.Contains(l, "CRASH: native exception") || !strings.Contains(l, "exit code 0x3 (not a native exception") ||
		strings.Index(l, "CRASH:") > strings.Index(l, "exit code 0x3") {
		t.Fatalf("the child's own line must come before the worker's line about its end:\n%s", l)
	}
	if Exits.Crashed.Load() != crashed || strings.Contains(l, "crashed") {
		t.Fatalf("exit 3 was called a crash:\n%s", l)
	}
}

// The classification the worker's log rests on.
func TestKindOfExit(t *testing.T) {
	for _, c := range []struct {
		code int
		want ExitKind
	}{
		{0, ExitClean}, {1, ExitCloseErr}, {2, ExitOther}, {3, ExitOther}, {7, ExitOther}, {0xBFFFFFFF, ExitOther},
		{int(int64(0xC0000005)), ExitCrash}, {int(int64(0xC0000409)), ExitCrash}, {int(int64(0xC000013A)), ExitCrash},
		{-1073741819, ExitCrash}, // 0xC0000005 as a signed 32-bit number
		{0xFFFFFFFF, ExitCrash},
	} {
		if got := KindOfExit(c.code); got != c.want {
			t.Errorf("KindOfExit(%#x) = %d, want %d", uint32(c.code), got, c.want)
		}
	}
}

// With the re-executed real child: the encoder's Close returns an
// error, the child says it and exits 1, the worker says "Close returned an
// error", counts CloseErr, and never "crashed".
func TestRealChildCloseErrorIsNotACrash(t *testing.T) {
	g := &rig{}
	c0 := g.config(modeOK, &Breaker{})
	c0.Spawn = realSpawn(t, "real-close-error", g.logf)
	c0.OpenTimeout, c0.FrameTimeout, c0.CloseGrace = 5*time.Second, 5*time.Second, 5*time.Second
	c, err := New(cfg, c0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encode(pic(1)); err != nil {
		t.Fatal(err)
	}
	crashed, ce := Exits.Crashed.Load(), Exits.CloseErr.Load()
	c.Close()
	waitFor(t, "the close error counted", func() bool { return Exits.CloseErr.Load() >= ce+1 })
	l := g.log()
	if Exits.Crashed.Load() != crashed || strings.Contains(l, "crashed") || strings.Contains(l, "contained crashes") {
		t.Fatalf("an orderly Close error was called a crash:\n%s", l)
	}
	if !strings.Contains(l, "ended: IMFShutdown") || !strings.Contains(l, "exit code 1: the encoder's Close returned an error") ||
		strings.Index(l, "ended: IMFShutdown") > strings.Index(l, "exit code 1") {
		t.Fatalf("the child's ended: line must come first, then the worker's words:\n%s", l)
	}
}

// A child that answers VP8 is refused (every frame would be
// labelled H.264); software takes over from the start.
func TestRealChildAnsweringVP8IsRefused(t *testing.T) {
	g := &rig{}
	c0 := g.config(modeOK, &Breaker{})
	c0.Spawn = realSpawn(t, "real-vp8", g.logf)
	c0.OpenTimeout, c0.FrameTimeout, c0.CloseGrace = 5*time.Second, 5*time.Second, 5*time.Second
	c, err := New(cfg, c0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Name() != "worker-sw" || !strings.Contains(g.log(), "unknown codec") {
		t.Fatalf("%q\n%s", c.Name(), g.log())
	}
}

// A child's name in the log is printable ASCII only.
func TestChildNameIsPrintableASCII(t *testing.T) {
	for in, want := range map[string]string{
		"mf-h264-hw":                      "mf-h264-hw",
		"a\x1b[31mred\r\nb":               "a[31mredb",
		"NVIDIA H.264 Encoder MFT \u00e9": "NVIDIA H.264 Encoder MFT ",
		strings.Repeat("x", 100):          strings.Repeat("x", 64),
		strings.Repeat("\u00e9", 40):      "",
	} {
		if got := childName(in); got != want {
			t.Errorf("childName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Only a capture time the worker sent, never a later one.
func TestCaptureTimeOnlyOneTheWorkerSent(t *testing.T) {
	x := &Client{}
	for i := int64(1); i <= 70; i++ { // more than the ring holds
		x.sentAt[x.sentN%capRing] = i * 1000
		x.sentN++
	}
	now := int64(70 * 1000)
	for _, c := range []struct {
		got  int64
		want bool
	}{
		{70000, true}, {69000, true}, {7000, true}, {6000, false} /* fell out of the ring */, {0, false},
		{70001, false}, {71000, false} /* later than the picture just sent */, {69500, false}, /* never sent */
	} {
		if g := x.captureWasSent(c.got, now); g != c.want {
			t.Errorf("captureWasSent(%d) = %v, want %v", c.got, g, c.want)
		}
	}
}

func TestCopyLinesCapsAndCuts(t *testing.T) {
	var in bytes.Buffer
	in.WriteString(strings.Repeat("y", 5000) + "\n")
	for i := 0; i < MaxLogLines+50; i++ {
		fmt.Fprintf(&in, "line %d\n", i)
	}
	var got []string
	copyLines(&in, func(s string) { got = append(got, s) })
	if len(got) != MaxLogLines+1 || got[len(got)-1] != "(more lines not copied)" {
		t.Fatalf("%d lines, last %q", len(got), got[len(got)-1])
	}
	for _, s := range got {
		if len(s) > 1024 {
			t.Fatalf("a line of %d bytes", len(s))
		}
	}
}

// What the watchdog hears of a Client. The software encoder that takes over is
// opened by many calls; until it is there FallbackDoing says which. And the client's own lines, written
// on the capture thread, are said to be log writes.
func TestDoingWhileTheFallbackOpensAndWhileTheLogBlocks(t *testing.T) {
	say := func(f func() (string, time.Time)) string { w, _ := f(); return w }
	for _, mid := range []bool{false, true} {
		g := &rig{}
		mode := modeOpenFail
		if mid {
			mode = modeCrashAt3
		}
		c := g.config(mode, nil)
		var mf doing.Mark
		inOpen, goOn := make(chan struct{}), make(chan struct{})
		inLog, logGo := make(chan struct{}), make(chan struct{})
		plain := c.Fallback
		c.Fallback = func(ec media.EncoderConfig) (media.Encoder, error) {
			mf.Set("mf MFTEnumEx")
			close(inOpen)
			<-goOn
			return plain(ec)
		}
		c.FallbackDoing = mf.Get
		c.Logf = func(f string, a ...any) {
			if strings.Contains(fmt.Sprintf(f, a...), "goes on with the software encoder") {
				close(inLog)
				<-logGo
			}
		}
		word := Doing // New has not returned the client yet
		done := make(chan error, 1)
		if mid {
			x, err := New(cfg, c)
			if err != nil {
				t.Fatal(err)
			}
			if w := say(Doing); w != "" {
				t.Fatalf("New returned and its word is still there: %q", w)
			}
			defer x.Close()
			word = x.Doing
			go func() {
				var err error
				for i := 1; i <= 3 && err == nil; i++ {
					_, err = x.Encode(pic(byte(i)))
				}
				done <- err
			}()
		} else {
			go func() {
				x, err := New(cfg, c)
				if err == nil {
					x.Close()
				}
				done <- err
			}()
		}
		<-inLog
		if w := say(word); w != doing.LogWrite {
			t.Errorf("mid-session %v, the log blocks: %q", mid, w)
		}
		close(logGo)
		<-inOpen
		if w := say(word); w != "mf MFTEnumEx" {
			t.Errorf("mid-session %v, the fallback opens: %q", mid, w)
		}
		close(goOn)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
