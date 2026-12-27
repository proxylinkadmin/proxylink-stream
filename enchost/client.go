// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Proc is a started child: its two pipes, a kill and a wait.
type Proc interface {
	Pid() int
	Stdin() io.WriteCloser
	Stdout() io.Reader
	// Kill ends the child at once. Safe to call more than once and after it
	// ended by itself.
	Kill()
	// Wait returns the child's exit code once it has ended. Called once.
	Wait() (code int, err error)
}

// Spawn starts one child.
type Spawn func() (Proc, error)

// Config is what the worker gives the client.
type Config struct {
	Spawn Spawn
	// Opt is marshalled into Open.Opt (mfh264.Options for H.264).
	Opt any
	// Fallback opens the in-process encoder that takes over when the child
	// fails (Microsoft's software H.264 encoder: synchronous, no threads of
	// its own, 0 crashes in every run so far).
	Fallback func(media.EncoderConfig) (media.Encoder, error)
	// FallbackDoing: the call Fallback is in while it has not returned (package doing); nil = unknown.
	FallbackDoing doing.Func
	Logf          func(string, ...any)
	// Breaker is shared by every session of one worker; nil = none.
	Breaker *Breaker

	OpenTimeout  time.Duration // 0 = DefaultOpenTimeout
	FrameTimeout time.Duration // 0 = DefaultFrameTimeout
	CloseGrace   time.Duration // 0 = DefaultCloseGrace
}

const (
	// DefaultOpenTimeout: activating and configuring a hardware transform
	// took well under a second in every run; 8 s is for a slow driver, and
	// is the longest a session's start can wait on the child.
	DefaultOpenTimeout = 8 * time.Second
	// DefaultFrameTimeout: the slowest hardware frame measured was 73 ms
	// (60 s runs). A child that has not answered a picture in
	// 2 s is hung: it is killed and software takes over.
	DefaultFrameTimeout = 2 * time.Second
	// DefaultCloseGrace: after Close the child has this long to finish its
	// teardown and exit; then it is killed. The session does not wait.
	DefaultCloseGrace = 5 * time.Second
)

// Breaker stops trying the child for the rest of a worker's life after
// Limit failures DURING sessions (a crash at the child's end, after Close,
// is not such a failure: the session had already ended). A new worker (the
// service starts one after any restart) tries again.
type Breaker struct {
	Limit int // 0 = 3
	mu    sync.Mutex
	fails int
}

func (b *Breaker) limit() int {
	if b.Limit <= 0 {
		return 3
	}
	return b.Limit
}

// Open says whether the child may be tried.
func (b *Breaker) Open() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.fails < b.limit()
}

// Fail counts one failure and says whether that one tripped it.
func (b *Breaker) Fail() (tripped bool) {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fails++
	return b.fails == b.limit()
}

// Stats is what the client counted. ChildStats is the child encoder's own
// counters as it last sent them (mfh264.Stats for H.264), not checked.
type Stats struct {
	InChild      bool            `json:"in_child"` // the child is encoding now
	Pid          int             `json:"pid,omitempty"`
	ChildName    string          `json:"child_name,omitempty"`
	FellBack     bool            `json:"fell_back"` // software in the worker took over
	FellBackWhy  string          `json:"fell_back_why,omitempty"`
	Frames       uint64          `json:"frames"`
	ChildStats   json.RawMessage `json:"child_stats,omitempty"`
	OpenMs       int64           `json:"open_ms"`
	MaxFrameMs   float64         `json:"max_frame_ms"`
	PipeBytesOut uint64          `json:"pipe_bytes_out"`
}

// Exits counts how children of this process ended after Close, for the
// worker's log (each word means only what it says):
//   - Clean: exit code 0.
//   - Crashed: an NTSTATUS exception code (0xC0000000 and above, such as
//     0xC0000005 or 0xC0000409): a native fault in the child's teardown,
//     exactly the defect this package contains.
//   - CloseErr: exit code 1, the child's own orderly "the encoder's Close
//     returned an error" (its `ended:` line says which). Not a crash.
//   - Other: any other code, said as the number.
//   - Killed: still running after the grace, ended by us.
var Exits struct {
	Clean, Crashed, CloseErr, Other, Killed atomic.Uint64
}

// ExitKind classifies a child's exit code after Close.
type ExitKind int

const (
	ExitClean ExitKind = iota
	ExitCrash
	ExitCloseErr
	ExitOther
)

// KindOfExit: an NTSTATUS exception code is a crash; 1 is the child's own
// Close error (encoderHost exits 1 only for that, after its `ended:` line);
// anything else is only its number.
func KindOfExit(code int) ExitKind {
	switch c := uint32(code); {
	case c == 0:
		return ExitClean
	case c >= 0xC0000000:
		return ExitCrash
	case c == 1:
		return ExitCloseErr
	}
	return ExitOther
}

// StatusDLLInitFailed is NTSTATUS 0xC0000142. For the encoder host it means
// the child ended while Windows loaded its DLLs, before main: under a
// restricted token, user32 could not connect it to its window station and
// desktop. Said in words so nobody has to look it up.
const StatusDLLInitFailed = 0xC0000142

// ExitWords says a child's exit code as a sentence fragment.
func ExitWords(code int) string {
	c := uint32(code)
	switch {
	case c == StatusDLLInitFailed:
		return "exit code 0xc0000142 (STATUS_DLL_INIT_FAILED: it ended while Windows loaded its DLLs, before its own code ran; " +
			"under a restricted token the documented causes are user32 refused by the window station or desktop it was started on, " +
			"console initialisation, or desktop heap)"
	case c >= 0xC0000000:
		return fmt.Sprintf("exit code %#x (a native exception)", c)
	}
	return fmt.Sprintf("exit code %#x", c)
}

type reply struct {
	t    byte
	p    []byte
	err  error
	when time.Time
}

// Client implements media.Encoder. One goroutine calls Encode and Close;
// SetBitrate and RequestKeyFrame may be called from any.
type Client struct {
	cfg  media.EncoderConfig
	c    Config
	name string
	at   doing.Mark           // what the thread that calls New, Encode or Close waits for, where no encoder says
	say  func(string, ...any) // c.Logf on that thread; the goroutines use c.Logf itself

	// the child, while it encodes
	proc    Proc
	quit    chan struct{} // closed when the child is let go of
	replies chan reply
	writes  chan []byte
	wrote   chan error

	// software in the worker, after a failure
	soft media.Encoder

	seq     uint32
	frame   []byte
	sentAt  [capRing]int64 // capture times sent to the child
	sentN   int
	pending atomic.Int64
	curBps  atomic.Int64
	wantKey atomic.Bool

	mu     sync.Mutex
	st     Stats
	closed bool
}

var _ media.Encoder = (*Client)(nil)

// New starts the child and opens its encoder. When that is not possible (the
// breaker is open, the child does not start, does not answer in time or
// answers with an error) it opens the fallback in the worker instead; only
// when that fails too is there an error.
func New(cfg media.EncoderConfig, c Config) (*Client, error) {
	if c.OpenTimeout <= 0 {
		c.OpenTimeout = DefaultOpenTimeout
	}
	if c.FrameTimeout <= 0 {
		c.FrameTimeout = DefaultFrameTimeout
	}
	if c.CloseGrace <= 0 {
		c.CloseGrace = DefaultCloseGrace
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	if c.Fallback == nil {
		return nil, errors.New("enchost: no fallback encoder")
	}
	x := &Client{cfg: cfg, c: c}
	x.say = x.at.Log(c.Logf)
	opening.Store(x)
	defer opening.CompareAndSwap(x, nil)
	x.curBps.Store(int64(cfg.BitrateBps))
	if !c.Breaker.Open() {
		if err := x.toSoftware("the encoder host failed too often in this worker's life"); err != nil {
			return nil, err
		}
		return x, nil
	}
	if err := x.start(); err != nil {
		if c.Breaker.Fail() {
			x.say("encoder host: %d failures in this worker's life; software only until the worker restarts", c.Breaker.limit())
		}
		if err := x.toSoftware(err.Error()); err != nil {
			return nil, err
		}
	}
	return x, nil
}

func (x *Client) start() error {
	t0 := time.Now()
	x.at.Set("encoder host: starting the child")
	p, err := x.c.Spawn()
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	x.proc = p
	x.replies = make(chan reply, 4)
	x.writes = make(chan []byte)
	x.wrote = make(chan error, 1)
	x.quit = make(chan struct{})
	go x.readLoop(p.Stdout(), x.replies, x.quit)
	go x.writeLoop(p.Stdin(), x.writes, x.wrote)

	opt, err := json.Marshal(x.c.Opt)
	if err != nil {
		x.kill("options")
		return fmt.Errorf("options: %w", err)
	}
	ob, _ := json.Marshal(Open{Cfg: x.cfg, Opt: opt})
	x.at.Set("encoder host: waiting for the child to open its encoder")
	r, err := x.ask(msg(MsgOpen, ob), x.c.OpenTimeout, MsgOpened)
	if err != nil {
		x.kill("open: " + err.Error())
		return fmt.Errorf("open: %w", err)
	}
	var o Opened
	if err := json.Unmarshal(r.p, &o); err != nil {
		x.kill("open: bad answer")
		return fmt.Errorf("open: bad answer: %w", err)
	}
	if o.Err != "" {
		x.kill("open refused")
		return fmt.Errorf("open: %s", o.Err)
	}
	if o.Codec != string(media.H264) { // the child runs mfh264 only, every frame is labelled H.264
		x.kill("open: unknown codec")
		return fmt.Errorf("open: unknown codec %q", o.Codec)
	}
	x.name = childName(o.Name)
	x.mu.Lock()
	x.st.InChild, x.st.Pid, x.st.ChildName = true, p.Pid(), x.name
	x.st.OpenMs = time.Since(t0).Milliseconds()
	x.mu.Unlock()
	x.say("encoder host: pid %d encodes (%s), opened in %d ms", p.Pid(), x.name, time.Since(t0).Milliseconds())
	return nil
}

// msg is a whole message, ready for the writer.
func msg(t byte, parts ...[]byte) []byte {
	n := 5
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	w := sliceWriter{&b}
	_ = Write(w, t, parts...)
	return b
}

type sliceWriter struct{ b *[]byte }

func (s sliceWriter) Write(p []byte) (int, error) { *s.b = append(*s.b, p...); return len(p), nil }

// readLoop delivers every message of the child until its stdout ends.
// Statistics are kept here; everything else goes to the one waiting call.
func (x *Client) readLoop(r io.Reader, out chan<- reply, quit <-chan struct{}) {
	defer close(out)
	var buf []byte
	for {
		t, p, nb, err := Read(r, buf, MsgOpened, MsgOut, MsgStats, MsgFail)
		buf = nb
		if err != nil {
			select {
			case out <- reply{err: err}:
			case <-quit:
			}
			return
		}
		if t == MsgStats {
			if len(p) <= MaxChildStats && json.Valid(p) { // worker.log gets at most this much
				x.mu.Lock()
				x.st.ChildStats = append(json.RawMessage(nil), p...)
				x.mu.Unlock()
			}
			continue
		}
		select {
		case out <- reply{t: t, p: append([]byte(nil), p...), when: time.Now()}:
		case <-quit:
			return
		}
	}
}

func (x *Client) writeLoop(w io.WriteCloser, in <-chan []byte, done chan<- error) {
	put := func(err error) { // never blocks: only the one waiting call reads it
		select {
		case done <- err:
		default:
		}
	}
	for b := range in {
		_, err := w.Write(b)
		put(err)
		if err != nil {
			break
		}
	}
	w.Close()
	for range in { // keep a sender from blocking after a write error
		put(io.ErrClosedPipe)
	}
}

// ask writes one message and waits for an answer of type want, both within
// d. The answer may arrive before the writer has said the write is done (the
// child read the whole message and answered at once); both are awaited. A
// MsgFail, the end of the child's output, a write error or the time running
// out is an error.
func (x *Client) ask(m []byte, d time.Duration, want byte) (reply, error) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case x.writes <- m:
	case <-timer.C:
		return reply{}, fmt.Errorf("no room to write in %s", d)
	case r, ok := <-x.replies:
		return reply{}, early(r, ok)
	}
	var got *reply
	written := false
	for !written || got == nil {
		select {
		case err := <-x.wrote:
			if err != nil {
				return reply{}, fmt.Errorf("write: %w", err)
			}
			written = true
		case r, ok := <-x.replies:
			if !ok || r.err != nil || got != nil {
				if got != nil && ok && r.err == nil {
					return reply{}, fmt.Errorf("a second answer (type %d) to one message", r.t)
				}
				return reply{}, early(r, ok)
			}
			if r.t == MsgFail {
				return reply{}, fmt.Errorf("the child gave up: %s", trimText(string(r.p)))
			}
			if r.t != want {
				return reply{}, fmt.Errorf("answer of type %d, %d expected", r.t, want)
			}
			got = &r
		case <-timer.C:
			if !written {
				return reply{}, fmt.Errorf("not taken in %s", d)
			}
			return reply{}, fmt.Errorf("no answer in %s", d)
		}
	}
	return *got, nil
}

func early(r reply, ok bool) error {
	switch {
	case !ok:
		return errors.New("the child's output had ended")
	case r.err != nil:
		if errors.Is(r.err, io.EOF) || errors.Is(r.err, io.ErrUnexpectedEOF) {
			return errors.New("the child's output ended (it crashed or exited)")
		}
		return r.err
	case r.t == MsgFail:
		return fmt.Errorf("the child gave up: %s", trimText(string(r.p)))
	}
	return fmt.Errorf("unasked message of type %d", r.t)
}

// kill ends the child now and logs how it ended, without waiting here.
func (x *Client) kill(why string) {
	p := x.proc
	if p == nil {
		return
	}
	x.proc = nil
	close(x.writes)
	close(x.quit)
	p.Kill()
	logf := x.c.Logf
	go func() {
		code, err := p.Wait()
		logf("encoder host: pid %d killed (%s); %s %v", p.Pid(), why, ExitWords(code), errOrEmpty(err))
	}()
	x.mu.Lock()
	x.st.InChild, x.st.Pid = false, 0
	x.mu.Unlock()
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// toSoftware opens the fallback in the worker. It starts with a key frame
// by itself (a new encoder's first picture is one).
func (x *Client) toSoftware(why string) error {
	cfg := x.cfg
	if b := x.curBps.Load(); b > 0 {
		cfg.BitrateBps = int(b)
	}
	x.mu.Lock()
	x.st.FellBack, x.st.FellBackWhy = true, trimText(why)
	x.mu.Unlock()
	x.say("encoder host: %s; this session goes on with the software encoder in the worker", why)
	x.at.Set("opening the software encoder")
	s, err := x.c.Fallback(cfg)
	if err != nil {
		return fmt.Errorf("enchost: the child failed (%s) and so did the fallback: %w", why, err)
	}
	x.mu.Lock()
	x.soft = s
	x.mu.Unlock()
	return nil
}

func (x *Client) software() media.Encoder {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.soft
}

// Doing: what the calling thread is in (package doing): the software encoder in the worker once it took
// over, and also while it is being opened; before that the child's start and its first answer. While the
// child encodes there is no word: every wait for its picture has its own limit.
func (x *Client) Doing() (string, time.Time) {
	soft := x.c.FallbackDoing
	if s := x.software(); s != nil {
		soft = func() (string, time.Time) { return doing.Of(s) }
	}
	return doing.Latest(x.at.Get, soft)()
}

// opening: the client New has not returned yet.
var opening atomic.Pointer[Client]

// Doing: Client.Doing for the client that New has not returned yet, "" when there is none.
func Doing() (string, time.Time) {
	if x := opening.Load(); x != nil {
		return x.Doing()
	}
	return "", time.Time{}
}

func (x *Client) Codec() media.Codec {
	if s := x.software(); s != nil {
		return s.Codec()
	}
	return media.H264
}

func (x *Client) Name() string {
	if s := x.software(); s != nil {
		return s.Name()
	}
	return x.name
}

func (x *Client) SetBitrate(bps int) {
	if bps <= 0 {
		return
	}
	x.curBps.Store(int64(bps))
	if s := x.software(); s != nil {
		s.SetBitrate(bps)
		return
	}
	x.pending.Store(int64(bps))
}

func (x *Client) RequestKeyFrame() {
	if s := x.software(); s != nil {
		s.RequestKeyFrame()
		return
	}
	x.wantKey.Store(true)
}

// Stats is a copy of the counters.
func (x *Client) Stats() Stats {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.st
	s.ChildStats = append(json.RawMessage(nil), x.st.ChildStats...)
	return s
}

var errClosed = errors.New("enchost: closed")

// Encode sends the picture to the child and waits for its answer. Any
// failure of the child ends the child; the picture is then encoded by the
// software encoder in the worker, and so is the rest of the session.
func (x *Client) Encode(f *media.Frame) (*media.EncodedFrame, error) {
	x.mu.Lock()
	closed := x.closed
	x.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	if s := x.software(); s != nil {
		return s.Encode(f)
	}
	if f.W != x.cfg.W || f.H != x.cfg.H {
		return nil, fmt.Errorf("enchost: picture is %dx%d, opened for %dx%d", f.W, f.H, x.cfg.W, x.cfg.H)
	}
	t0 := time.Now()
	ef, err := x.encodeInChild(f)
	if err != nil {
		x.kill("frame: " + err.Error())
		if x.c.Breaker.Fail() {
			x.say("encoder host: %d failures in this worker's life; software only until the worker restarts", x.c.Breaker.limit())
		}
		if err := x.toSoftware("frame " + fmt.Sprint(x.seq) + ": " + err.Error()); err != nil {
			return nil, err
		}
		return x.software().Encode(f)
	}
	ms := float64(time.Since(t0).Microseconds()) / 1000
	x.mu.Lock()
	x.st.Frames++
	if ms > x.st.MaxFrameMs {
		x.st.MaxFrameMs = ms
	}
	x.mu.Unlock()
	return ef, nil
}

func (x *Client) encodeInChild(f *media.Frame) (*media.EncodedFrame, error) {
	x.seq++
	n := 5 + FrameHeaderLen + I420Size(f.W, f.H)
	if cap(x.frame) < n {
		x.frame = make([]byte, n)
	}
	b := x.frame[:n]
	b[0] = MsgFrame
	putU32(b[1:], uint32(n-5))
	fh := FrameHeader{Seq: x.seq, W: f.W, H: f.H, BitrateBps: int(x.pending.Swap(0)), Key: x.wantKey.Swap(false)}
	if !f.Captured.IsZero() {
		fh.CapturedNs = f.Captured.UnixNano()
	}
	fh.Put(b[5:])
	if fh.CapturedNs != 0 {
		x.sentAt[x.sentN%capRing] = fh.CapturedNs
		x.sentN++
	}
	packI420(b[5+FrameHeaderLen:], f)
	r, err := x.ask(b, x.c.FrameTimeout, MsgOut)
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	x.st.PipeBytesOut += uint64(n)
	x.mu.Unlock()
	oh, data, err := ParseOut(r.p)
	if err != nil {
		return nil, err
	}
	if oh.Seq != x.seq {
		return nil, fmt.Errorf("answer for picture %d, %d expected", oh.Seq, x.seq)
	}
	if oh.None {
		return nil, nil
	}
	ef := &media.EncodedFrame{Codec: media.H264, Data: data, Key: oh.Key}
	ef.Captured = f.Captured
	if x.captureWasSent(oh.CapturedNs, fh.CapturedNs) {
		ef.Captured = time.Unix(0, oh.CapturedNs)
	}
	return ef, nil
}

func putU32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

func packI420(dst []byte, f *media.Frame) {
	w, h, o := f.W, f.H, 0
	for y := 0; y < h; y++ {
		o += copy(dst[o:o+w], f.Y[y*f.StrideY:y*f.StrideY+w])
	}
	cw, ch := w/2, h/2
	for _, pl := range [][]byte{f.U, f.V} {
		for y := 0; y < ch; y++ {
			o += copy(dst[o:o+cw], pl[y*f.StrideC:y*f.StrideC+cw])
		}
	}
}

// Close ends the session's encoder without waiting for the child: Close is
// sent, its input closed, and a goroutine waits CloseGrace for it to exit
// (then kills it) and logs how it ended. Whatever the child's teardown does,
// it happens after the session ended, in another process.
func (x *Client) Close() error {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return nil
	}
	x.closed = true
	x.st.InChild = false
	x.mu.Unlock()
	var err error
	if s := x.software(); s != nil {
		err = s.Close()
	}
	p := x.proc
	if p == nil {
		return err
	}
	x.proc = nil
	writes, quit, logf, grace := x.writes, x.quit, x.c.Logf, x.c.CloseGrace
	go func() {
		defer close(quit)
		select { // the writer is idle between frames; never block on it
		case writes <- msg(MsgClose):
		case <-time.After(grace):
		}
		close(writes)
		done := make(chan struct{})
		var code int
		var werr error
		go func() { code, werr = p.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(grace):
			p.Kill()
			<-done
			Exits.Killed.Add(1)
			logf("encoder host: pid %d did not exit %s after Close; killed (exit code %#x). The session had already ended.", p.Pid(), grace, uint32(code))
			return
		}
		if werr != nil {
			Exits.Other.Add(1)
			logf("encoder host: pid %d ended after Close; its exit code could not be read (%v). The session had already ended.", p.Pid(), werr)
			return
		}
		switch KindOfExit(code) {
		case ExitClean:
			Exits.Clean.Add(1)
			logf("encoder host: pid %d exited cleanly after Close", p.Pid())
		case ExitCrash:
			Exits.Crashed.Add(1)
			logf("encoder host: pid %d ended after Close with exit code %#x (a native exception: crashed). The session had already ended; nothing was lost (contained crashes in this worker: %d)",
				p.Pid(), uint32(code), Exits.Crashed.Load())
		case ExitCloseErr:
			Exits.CloseErr.Add(1)
			logf("encoder host: pid %d ended after Close with exit code 1: the encoder's Close returned an error (its line above says which); not a crash. The session had already ended.", p.Pid())
		default:
			Exits.Other.Add(1)
			logf("encoder host: pid %d ended after Close with exit code %#x (not a native exception, not the Close error). The session had already ended.", p.Pid(), uint32(code))
		}
	}()
	return err
}

// capRing: how many recent capture times the worker remembers. An encoder
// holds a few pictures at most; 64 is far past any real delay.
const capRing = 64

// MaxChildStats: the child's counters, as JSON, are kept only up to this size.
const MaxChildStats = 4 << 10

// captureWasSent: the capture time the child reports for an
// output is taken only when it is one the worker sent in this session and
// not later than the picture just sent; else the worker's own time stands. A
// corrupted child cannot move the RTP clock.
func (x *Client) captureWasSent(got, now int64) bool {
	if got == 0 || (now != 0 && got > now) {
		return false
	}
	n := x.sentN
	if n > capRing {
		n = capRing
	}
	for i := 0; i < n; i++ {
		if x.sentAt[i] == got {
			return true
		}
	}
	return false
}

// childName: printable ASCII only, at most 64 bytes, so a name
// from the child never carries a control character or a cut UTF-8 sequence
// into Hello, the stats or the relay's log.
func childName(s string) string {
	b := make([]byte, 0, 64)
	for i := 0; i < len(s) && len(b) < 64; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b = append(b, c)
		}
	}
	return string(b)
}
