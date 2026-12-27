// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
	"github.com/proxylinkadmin/proxylink-stream/synth"
)

// ---- the judge, with a clock of the test's own ---------------------------------------------

type judged struct {
	j   *judge
	now time.Time
	all verdict // everything it said so far
}

func newJudged() *judged {
	t0 := time.Unix(1_800_000_000, 0)
	return &judged{now: t0, j: &judge{hangAfter: 10 * time.Second, endAfter: 45 * time.Second, tick: watchTick, last: t0}}
}

// run: looks every tick for d; call gives the call of each look. It stops at hung or stuck.
func (g *judged) run(d time.Duration, ended bool, call func(at time.Duration) *callNow) (at time.Duration) {
	for at = watchTick; at <= d; at += watchTick {
		g.now = g.now.Add(watchTick)
		v := g.j.look(g.now, ended, call(at))
		g.all.live = g.all.live || v.live
		g.all.slow = g.all.slow || v.slow
		if v.hung || v.stuck {
			g.all.hung, g.all.stuck = v.hung, v.stuck
			return at
		}
	}
	return d
}

func inNothing(time.Duration) *callNow { return nil }

func oneCall(what string) func(time.Duration) *callNow {
	op := &callOp{what: what}
	return func(time.Duration) *callNow { return &callNow{op: op} }
}

func TestTheJudgeOneCallThatDoesNotReturnIsAHang(t *testing.T) {
	g := newJudged()
	if at := g.run(time.Minute, true, oneCall("capture Next")); !g.all.hung || at < 10*time.Second || at > 11*time.Second {
		t.Fatalf("after %s: %+v", at, g.all)
	}
	// in a session that goes on it is said and nothing more, however long; and once the session is
	// told to end the call still gets its time
	g = newJudged()
	c := oneCall("encoder Encode")
	g.run(30*time.Second, false, c)
	if !g.all.live || g.all.hung || g.all.stuck {
		t.Fatalf("a live session: %+v", g.all)
	}
	if at := g.run(time.Minute, true, c); !g.all.hung || at < 9*time.Second || at > 11*time.Second {
		t.Fatalf("told to end during it: after %s %+v", at, g.all)
	}
}

// The service (8 + 8 s), the files part (20 s) and the input loop: slow, said once, no hang.
func TestTheJudgeASlowEndIsNoHang(t *testing.T) {
	g := newJudged()
	g.run(44*time.Second, true, inNothing)
	if g.all.hung || g.all.stuck || !g.all.slow {
		t.Fatalf("%+v", g.all)
	}
	// ... and an end that never comes still ends the worker, not as a hang
	if at := g.run(time.Minute, true, inNothing); !g.all.stuck || g.all.hung || at > 2*time.Second {
		t.Fatalf("after 44 s + %s: %+v", at, g.all)
	}
}

// A duplication that is rebuilt slowly: the outer call does not return, but every Windows call in it does.
func TestTheJudgeACallThatMovesOnIsNoHang(t *testing.T) {
	g := newJudged()
	op := &callOp{what: "capture Next"}
	moving := func(at time.Duration) *callNow {
		return &callNow{op: op, inner: "dxgi DuplicateOutput", at: time.Unix(int64(at/(6*time.Second)), 0)}
	}
	g.run(30*time.Second, true, moving)
	if g.all.hung || g.all.stuck {
		t.Fatalf("%+v", g.all)
	}
}

// A thread that writes to a log that blocks is in no call, however long; the worker ends
// at EndAfter, not as a hang. A driver call right after the log write is judged as always.
func TestTheJudgeALogThatBlocksIsNoHang(t *testing.T) {
	op := &callOp{what: "encoder Close"}
	inLog := func(time.Duration) *callNow { return &callNow{op: op, inner: doing.LogWrite} }
	g := newJudged()
	g.run(30*time.Second, false, inLog)
	if g.all.live {
		t.Fatal("a live session: said as a call that does not return")
	}
	if at := g.run(time.Minute, true, inLog); g.all.hung || !g.all.slow || !g.all.stuck || at < 45*time.Second || at > 46*time.Second {
		t.Fatalf("after %s: %+v", at, g.all)
	}
	g = newJudged()
	g.run(20*time.Second, true, inLog)
	call := func(time.Duration) *callNow { return &callNow{op: op, inner: "mf Shutdown"} }
	if at := g.run(time.Minute, true, call); !g.all.hung || at < 10*time.Second || at > 11*time.Second {
		t.Fatalf("the call after the log write: after %s %+v", at, g.all)
	}
}

// The PC stands still for 20 s while a call runs and the session was told to end.
func TestTheJudgeAStalledPCIsNoHang(t *testing.T) {
	g := newJudged()
	c := oneCall("capture Next")
	g.run(5*time.Second, true, c)
	g.now = g.now.Add(20 * time.Second)
	v := g.j.look(g.now, true, c(0))
	if v.hung || v.stuck || v.stall != 20*time.Second || g.j.stalls != 1 {
		t.Fatalf("the look after the gap: %+v", v)
	}
	if at := g.run(time.Minute, true, c); !g.all.hung || at < 4*time.Second || at > 6*time.Second {
		t.Fatalf("the call still gets the rest of its 10 s: %s %+v", at, g.all)
	}
}

// ---- the watchdog itself -------------------------------------------------------------------

type watched struct {
	mu    sync.Mutex
	lines []string
	hung  chan string
	stuck chan string
	x     *sess
}

func (w *watched) log() string { w.mu.Lock(); defer w.mu.Unlock(); return strings.Join(w.lines, "\n") }

func watch(t *testing.T, change func(*Config)) *watched {
	w := &watched{hung: make(chan string, 4), stuck: make(chan string, 4)}
	cfg := Config{HangAfter: 200 * time.Millisecond, EndAfter: 3 * time.Second, PacerBurst: 3, StartBps: 1e6, MaxBps: 4e6,
		OnHung: func(s string) { w.hung <- s }, OnStuck: func(s string) { w.stuck <- s },
		Logf: func(f string, a ...any) {
			w.mu.Lock()
			w.lines = append(w.lines, fmt.Sprintf(f, a...))
			w.mu.Unlock()
		}}
	if change != nil {
		change(&cfg)
	}
	w.x = newSess(context.Background(), &Agent{cfg: cfg}, nil, pcctl.Start{})
	t.Cleanup(func() {
		w.x.cancel(nil)
		select {
		case <-w.x.done:
		default:
			close(w.x.done)
		}
	})
	return w
}

// The files part's end takes longer than HangAfter: nobody ends the worker, one line names the wait.
func TestAWaitForTheFilesPartIsNoHang(t *testing.T) {
	w := watch(t, nil)
	w.x.waiting("the files part's end")
	w.x.cancel(errors.New("stopped by the server"))
	time.Sleep(time.Second)
	close(w.x.done)
	time.Sleep(50 * time.Millisecond)
	select {
	case s := <-w.hung:
		t.Fatalf("a hang: %s", s)
	case s := <-w.stuck:
		t.Fatalf("stuck: %s", s)
	default:
	}
	l := w.log()
	if strings.Count(l, "slow end, not a hang") != 1 || !strings.Contains(l, "for the files part's end") || !strings.Contains(l, "stopped by the server") {
		t.Fatalf("log: %s", l)
	}
}

type sayer struct{ since time.Time }

func (s sayer) Doing() (string, time.Time) { return "dxgi AcquireNextFrame", s.since }

func TestTheHangLineNamesTheCallAndTheSession(t *testing.T) {
	w := watch(t, nil)
	w.x.sent.Store(84)
	w.x.lastPic.Store(time.Now().UnixNano())
	w.x.enter("capture Next", sayer{time.Now().Add(time.Millisecond)})
	w.x.waiting("the capture thread's end")
	w.x.cancel(errors.New("control connection lost"))
	select {
	case s := <-w.hung:
		t.Log(s)
		for _, want := range []string{"session 00000000: a capture or encoder call is hung: capture Next (dxgi AcquireNextFrame) has not returned for 0.",
			"told to end 0.", "(control connection lost)", "for the capture thread's end", "84 frames sent", "last picture 0."} {
			if !strings.Contains(s, want) {
				t.Errorf("no %q", want)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not reported")
	}
}

// steps: work that makes one outside call after the other and says each in its mark.
func steps(m *doing.Mark, n int, each time.Duration) {
	for i := 0; i < n; i++ {
		m.Set(fmt.Sprintf("call %d", i))
		time.Sleep(each)
	}
}

// An open made of many calls takes longer than HangAfter after the session was told to
// end, and every call in it returns: no hang. One that does not return is a hang, and it is named.
func TestASlowOpenIsNoHangAndAHungOneIsNamed(t *testing.T) {
	const slow, each = 12, 50 * time.Millisecond // 0.6 s in all; HangAfter is 0.2 s
	enc := func(c media.EncoderConfig) media.Encoder { return synth.NewFakeEncoder(media.H264, c) }
	src := func() FrameSource { return synth.NewSource(320, 180, 30, "idle") }
	never := make(chan struct{})
	defer close(never)
	for _, c := range []struct {
		name, outer            string
		source, encoder, hangs bool
		remake                 bool
	}{
		{name: "slow source", source: true},
		{name: "slow encoder", encoder: true},
		{name: "slow encoder for a new size", encoder: true, remake: true},
		{name: "hung source", source: true, hangs: true, outer: "capture open"},
		{name: "hung encoder", encoder: true, hangs: true, outer: "encoder open"},
		{name: "hung encoder for a new size", encoder: true, remake: true, hangs: true, outer: "encoder open (a new picture size or screen)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var m doing.Mark
			work := func(it bool) {
				if it {
					steps(&m, slow, each)
					if c.hangs {
						m.Set("the driver")
						<-never
					}
				}
			}
			w := watch(t, func(cfg *Config) {
				cfg.FPS = 30
				cfg.SourceDoing, cfg.EncoderDoing = m.Get, m.Get
				cfg.NewSource = func() (FrameSource, error) { work(c.source); return src(), nil }
				cfg.NewEncoder = func(_ byte, ec media.EncoderConfig) (media.Encoder, error) { work(c.encoder); return enc(ec), nil }
			})
			w.x.cancel(errors.New("lost"))
			done := make(chan struct{})
			if c.remake {
				go func() { defer close(done); _, _ = w.x.remake(640, 360, false) }()
			} else {
				go w.x.captureLoop(make(chan ready, 1), nil, done)
			}
			select {
			case s := <-w.hung:
				if want := "hung: " + c.outer + " (the driver) has not returned for"; !c.hangs || !strings.Contains(s, want) {
					t.Fatalf("reported: %s", s)
				}
			case s := <-w.stuck:
				t.Fatalf("stuck: %s", s)
			case <-done:
				if c.hangs {
					t.Fatal("it returned: this tests nothing")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("neither done nor reported")
			}
		})
	}
}

// loggingEnc: an encoder whose teardown writes a line, as mfh264's does.
type loggingEnc struct {
	media.Encoder
	at   doing.Mark
	logf func(string, ...any)
}

func (e *loggingEnc) Doing() (string, time.Time) { return e.at.Get() }

// The log blocks while the encoder is torn down. No exit 3; the
// worker still ends, at EndAfter, and the line says what the thread was in.
func TestABlockedLogInATeardownIsStuckNotHung(t *testing.T) {
	never := make(chan struct{})
	defer close(never)
	w := watch(t, func(c *Config) { c.EndAfter = 900 * time.Millisecond })
	e := &loggingEnc{}
	e.logf = e.at.Log(func(string, ...any) { <-never })
	t0 := time.Now()
	go func() {
		w.x.enter("encoder Close", e)
		e.at.Set("mf ProcessMessage 0x10000003")
		e.logf("mf teardown: shutdown")
	}()
	time.Sleep(20 * time.Millisecond)
	w.x.cancel(errors.New("lost"))
	select {
	case s := <-w.hung:
		t.Fatalf("a hang: %s", s)
	case s := <-w.stuck:
		if d := time.Since(t0); d < 800*time.Millisecond || !strings.Contains(s, "encoder Close (writing a line to the log)") || w.x.a.C.Hung.Load() != 0 {
			t.Fatalf("after %s: %s", d, s)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("a log that blocks for ever kept the worker")
	}
}

// DefaultEndAfter is above the longest end in which every wait keeps its own limit. A
// change of one of the limits must come here.
func TestTheEndLimitIsAboveTheLongestHonestEnd(t *testing.T) {
	if honest := filesEndWait + 3*svcpipe.AnswerWait; DefaultEndAfter <= honest {
		t.Fatalf("the worker ends itself after %s, an honest end may take %s", DefaultEndAfter, honest)
	}
}

// The word a source left from before this call does not name it.
func TestAWordFromAnEarlierCallIsNotThisOne(t *testing.T) {
	x := &sess{}
	x.enter("capture Next", sayer{time.Now().Add(-time.Second)})
	if s := x.callNow().String(); s != "capture Next" {
		t.Fatal(s)
	}
}

// A log that blocks for ever (and holds the statistics' lock, as the first write error's line does)
// delays the end of a hung worker by logWait at most.
func TestABlockedLogDoesNotDelayTheExit(t *testing.T) {
	never := make(chan struct{})
	defer close(never)
	blocked := func(string, ...any) { <-never }
	codes := make(chan int, 1)
	w := watch(t, func(c *Config) {
		c.Logf = blocked
		c.OnHung = func(why string) { endWorker(blocked, why, svcpipe.ExitHung, func(n int) { codes <- n }) }
	})
	w.x.mu.Lock()
	defer w.x.mu.Unlock()
	w.x.enter("encoder Encode", nil)
	t0 := time.Now()
	w.x.cancel(errors.New("lost"))
	select {
	case n := <-codes:
		if took := time.Since(t0); n != 3 || took > 200*time.Millisecond+logWait+500*time.Millisecond {
			t.Fatalf("exit %d after %s", n, took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a blocked log kept the hung worker alive")
	}
}

// A session that never ends, with no call hung, still gives the PC back, and not as a hang.
func TestAnEndThatNeverComesIsStuckNotHung(t *testing.T) {
	w := watch(t, func(cfg *Config) { cfg.EndAfter = 400 * time.Millisecond })
	w.x.waiting("the input loop's end")
	w.x.cancel(errors.New("lost"))
	select {
	case s := <-w.stuck:
		if !strings.Contains(s, "no single capture or encoder call hung") || w.x.a.C.Hung.Load() != 0 || w.x.a.C.Stuck.Load() != 1 {
			t.Fatal(s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a session that never ends was never reported")
	}
}
