// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

// Copy and paste in a support session, whole: the service, a real worker, the real pipe and helper loop, and a
// clipboard in memory where Windows has its own.

import (
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// pcClip is the clipboard of the person at the PC and the helper processes that serve it.
type pcClip struct {
	seq     atomic.Uint32 // Windows' number of the clipboard's content
	starts  atomic.Int32
	running atomic.Int32
	reads   atomic.Int32
	hang    chan struct{} // not nil: a read or a put waits until it is closed
	long    atomic.Bool   // the text is over the limit
	onRead  func()

	mu   sync.Mutex
	text string
}

func (c *pcClip) set(s string) { c.mu.Lock(); c.text = s; c.mu.Unlock(); c.seq.Add(1) }
func (c *pcClip) now() string  { c.mu.Lock(); defer c.mu.Unlock(); return c.text }

func (c *pcClip) start() (io.ReadCloser, io.WriteCloser, func(), error) {
	c.starts.Add(1)
	c.running.Add(1)
	in, toHelper := io.Pipe()
	fromHelper, out := io.Pipe()
	go func() {
		defer c.running.Add(-1)
		defer out.Close()
		_ = svcpipe.ServeHelper(in, out, func(u []uint16) error { c.wait(); c.set(string(utf16.Decode(u))); return nil },
			func() ([]uint16, uint32, error) {
				c.reads.Add(1)
				c.wait()
				if c.onRead != nil {
					c.onRead()
				}
				if c.long.Load() {
					return nil, 7, svcpipe.ErrClipTooLong
				}
				return utf16.Encode([]rune(c.now())), 7, nil
			})
	}()
	return fromHelper, toHelper, func() { in.Close(); out.Close() }, nil
}

func (c *pcClip) wait() {
	if c.hang != nil {
		<-c.hang
	}
}

func (c *pcClip) gone(t *testing.T) {
	t.Helper()
	for i := 0; c.running.Load() != 0; i++ {
		if i > 200 {
			t.Fatal("a clipboard helper is still there")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func withClipboard(h *fakeHost) {
	h.config = strings.Replace(h.config, `"clipboard":false`, `"clipboard":true`, 1)
}

// clipWindow: a window whose grant names these rights, and a technician who sends what ingest would forward.
func (r *together) clipWindow(named string) *sender {
	r.t.Helper()
	r.named = named
	r.window()
	r.next(pcctl.TypeInputState)
	return &sender{r: r, seal: input.NewSealer(r.sess, r.key),
		gate: input.NewGate(r.sess, input.IngestKey(r.key), input.RightInput|input.RightClipToPC|input.RightClipFromPC)}
}

func (s *sender) seqOf(e input.Event) uint64 {
	s.r.t.Helper()
	ch, sealed := s.seal.Seal(e)
	fwd, _, seq, res := s.gate.Check(ch, sealed, time.Now())
	if fwd == nil {
		s.r.t.Fatalf("our own gate: %s", res)
	}
	if err := s.r.srv.Write(pcctl.TypeInput, fwd); err != nil {
		s.r.t.Fatal(err)
	}
	return seq
}

func (s *sender) answer(e input.Event) input.Result {
	s.r.t.Helper()
	seq := s.seqOf(e)
	for {
		for _, a := range input.ParseAcks(s.r.next(pcctl.TypeAck)) {
			if a.Ch == input.ChanIn && a.Seq == seq {
				return a.Result
			}
		}
	}
}

func (s *sender) get(copyKey uint64) (string, byte) {
	s.r.t.Helper()
	s.seqOf(input.Event{Kind: input.KindClipGet, CopyKey: copyKey})
	a, ok := input.ParseClipText(s.r.next(pcctl.TypeClipText))
	if !ok || !input.CheckClipText(s.r.key, s.r.sess, a) || a.CopyKey != copyKey {
		s.r.t.Fatalf("the answer: %v %+v", ok, a)
	}
	return string(utf16.Decode(a.Units)), a.Flags
}

func TestClipboardOfASupportSession(t *testing.T) {
	r := newTogether(t, newHeldKeys(), withClipboard)
	s := r.clipWindow(plss.RightsClipboard)
	if n := <-r.h.notices; !strings.Contains(n[0], "sign-in screen, and can copy and paste text between this PC and theirs. Locking") ||
		!strings.Contains(n[1], "και στον δικό του. Το κλείδωμα") {
		t.Fatalf("the bar says %q", n)
	}
	long := strings.Repeat("Καλημέρα ab", 500)
	if res := s.answer(input.Event{Kind: input.KindClipPut, Units: utf16.Encode([]rune(long))}); res != input.Applied || r.h.clip.now() != long {
		t.Fatalf("a put: %v, %d characters", res, len(r.h.clip.now()))
	}
	r.h.clip.set("ένα παλιό μυστικό")
	s.seqOf(input.Event{Kind: input.KindKey, Scan: 0x1D, Flags: input.FlagDown})
	k := s.seqOf(input.Event{Kind: input.KindKey, Scan: 0x2E, Flags: input.FlagDown})
	if text, flags := s.get(k); text != "" || flags != 0 || r.h.clip.reads.Load() != 0 {
		t.Fatalf("Ctrl+C copied nothing, and it gave %q", text)
	}
	r.h.clip.set("νέο κείμενο")
	if text, flags := s.get(k); text != "νέο κείμενο" || flags != input.ClipChanged || r.h.clip.reads.Load() != 1 {
		t.Fatalf("Ctrl+C copied, and it gave %q (%d)", text, flags)
	}
	if text, _ := s.get(0); text != "νέο κείμενο" { // the button
		t.Fatalf("Copy from PC gave %q", text)
	}
	r.press()
	r.end(ExitPersonEnd)
	r.h.clip.gone(t)
	if n := r.h.clip.starts.Load(); n != 1 {
		t.Errorf("%d helpers", n)
	}
	for _, text := range []string{"Καλημέρα", "μυστικό", "κείμενο"} {
		if strings.Contains(r.h.log(), text) {
			t.Fatalf("a text is in the log:\n%s", r.h.log())
		}
	}
}

// What config.json says and what the grant names.
func TestClipboardConfigAndGrantTogether(t *testing.T) {
	for _, c := range []struct {
		name          string
		config, grant bool
	}{{"config only", true, false}, {"neither", false, false}, {"grant only", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newTogether(t, newHeldKeys(), func(h *fakeHost) {
				if c.config {
					withClipboard(h)
				}
			})
			if asked := strings.Contains(strings.Join(r.h.acts(), ", "), "clipboard 1"); asked != c.config {
				t.Errorf("Windows was asked for the clipboard's person: %v", asked)
			}
			if c.grant { // our server broke the promise of the box: all of it ends
				r.named = plss.RightsClipboard
				r.sess = [16]byte{6: 0x40, 8: 0x80}
				r.ask(pcctl.TypeStart, pcctl.Start{Session: r.sess, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}.Marshal(), "start")
				r.end(ExitRefused)
				if len(r.h.notices) != 0 {
					t.Error("the bar was shown")
				}
			} else {
				s := r.clipWindow(plss.Rights)
				if n := <-r.h.notices; strings.Contains(n[0], "paste") {
					t.Errorf("the bar says %q", n[0])
				}
				for _, e := range []input.Event{{Kind: input.KindClipPut, Units: []uint16{65}}, {Kind: input.KindClipGet}} {
					if res := s.answer(e); res != input.NoRight {
						t.Errorf("kind %v: %v", e.Kind, res)
					}
				}
				// and the service itself says no, whatever its worker asks
				if res, _ := r.h.server.Load().Handle(svcpipe.TClipGet, nil); res != input.NoRight {
					t.Errorf("the service: %v", res)
				}
				close(r.stop)
				r.end(ExitStopped)
			}
			if n := r.h.clip.starts.Load(); n != 0 {
				t.Errorf("%d helpers were started", n)
			}
		})
	}
}

// Every end of a window ends the helper.
func TestNoClipboardHelperOutlivesItsWindow(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(r *together)
		ends uint32 // 0: the support session goes on
	}{
		{"End session", func(r *together) { r.press() }, ExitPersonEnd},
		{"the service is stopped", func(r *together) { close(r.stop) }, ExitStopped},
		{"the tool is gone", func(r *together) { close(r.h.parentDone) }, ExitToolGone},
		{"another session has the console", func(r *together) { r.h.mu.Lock(); r.h.console = 2; r.h.mu.Unlock() }, 0},
		{"the bar is lost", func(r *together) { r.h.mu.Lock(); lost := r.h.lost; r.h.mu.Unlock(); lost() }, 0},
		{"the technician's window is closed", func(r *together) { _ = r.srv.Write(pcctl.TypeStop, []byte("closed")) }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newTogether(t, newHeldKeys(), withClipboard)
			s := r.clipWindow(plss.RightsClipboard)
			if res := s.answer(input.Event{Kind: input.KindClipPut, Units: []uint16{65}}); res != input.Applied || r.h.clip.running.Load() != 1 {
				t.Fatalf("%v, %d helpers", res, r.h.clip.running.Load())
			}
			c.do(r)
			if c.ends != 0 {
				r.end(c.ends)
			}
			r.h.clip.gone(t)
			if c.ends == 0 {
				close(r.stop)
				r.end(ExitStopped)
			}
		})
	}
}

// No answer to "who is signed in": the session goes on. No helper starts while another session has the console.
func TestClipboardWithoutAPersonOrTheConsole(t *testing.T) {
	h := newHost()
	withClipboard(h)
	h.clipErr = errors.New("no token")
	r := start(t, h)
	w := r.worker()
	if !strings.Contains(h.log(), "no clipboard in this session: Windows did not say who is signed in: no token") {
		t.Error(h.log())
	}
	r.set(func(h *fakeHost) { h.console = 2 })
	if _, _, _, err := w.srv.P.StartHelper(); !errors.Is(err, svcpipe.ErrNoUser) {
		t.Errorf("a helper beside another session: %v", err)
	}
	close(r.stop)
	r.ends(ExitStopped)
}

// The lock screen's first picture is on the desktop "Default", which is what heldKeys says all the time: the
// worker lets a put and a get through, and the service refuses them.
func TestNoClipboardOnALockedPC(t *testing.T) {
	r := newTogether(t, newHeldKeys(), withClipboard)
	s := r.clipWindow(plss.RightsClipboard)
	r.h.clip.set("a password")
	lock := func(word string) { r.h.mu.Lock(); r.h.lock = word; r.h.mu.Unlock() }
	put, get := input.Event{Kind: input.KindClipPut, Units: []uint16{65}}, input.Event{Kind: input.KindClipGet}
	for _, word := range []string{"session-locked", "session-lock-unknown"} {
		lock(word)
		for _, e := range []input.Event{put, get} {
			if res := s.answer(e); res != input.SecureDesktop {
				t.Errorf("%s, kind %v: %v", word, e.Kind, res)
			}
		}
	}
	if n := r.h.clip.starts.Load(); n != 0 || r.h.clip.now() != "a password" {
		t.Errorf("%d helpers, the clipboard holds %q", n, r.h.clip.now())
	}
	lock("")
	r.h.clip.onRead = func() { lock("session-locked") } // while the helper works
	if res := s.answer(get); res != input.SecureDesktop || r.h.clip.reads.Load() != 1 {
		t.Errorf("locked during the get: %v, %d reads", res, r.h.clip.reads.Load())
	}
	r.press()
	r.end(ExitPersonEnd)
	r.h.clip.gone(t)
	for _, want := range []string{"(session-locked)", "(session-lock-unknown)", "copy and paste again"} {
		if !strings.Contains(r.h.log(), want) {
			t.Errorf("the log lacks %q:\n%s", want, r.h.log())
		}
	}
}

// A helper that runs already, and another Windows session at the console: nothing is put, nothing is read, and
// a text that was being read stays here. The service is asked itself: it says no before it ends the worker.
func TestNoClipboardBesideAnotherConsole(t *testing.T) {
	r := newTogether(t, newHeldKeys(), withClipboard)
	s := r.clipWindow(plss.RightsClipboard)
	if res := s.answer(input.Event{Kind: input.KindClipPut, Units: []uint16{65}}); res != input.Applied {
		t.Fatal(res)
	}
	srv, console := r.h.server.Load(), func(n uint32) { r.h.mu.Lock(); r.h.console = n; r.h.mu.Unlock() }
	r.h.clip.onRead = func() { console(2) }
	if res, body := srv.Handle(svcpipe.TClipGet, nil); res != input.SecureDesktop || len(body) != 0 || r.h.clip.reads.Load() != 1 {
		t.Errorf("the console moved during the get: %v, %d bytes, %d reads", res, len(body), r.h.clip.reads.Load())
	}
	for _, typ := range []byte{svcpipe.TClipPut, svcpipe.TClipGet} {
		var p []byte
		if typ == svcpipe.TClipPut {
			p = []byte{0, 66}
		}
		if res, _ := srv.Handle(typ, p); res == input.Applied {
			t.Errorf("%c beside another console: %v", typ, res)
		}
	}
	if r.h.clip.now() != "A" || r.h.clip.reads.Load() != 1 {
		t.Errorf("the clipboard holds %q, read %d times", r.h.clip.now(), r.h.clip.reads.Load())
	}
	close(r.stop)
	r.end(ExitStopped)
	r.h.clip.gone(t)
}

// A text over the limit: the technician hears that, and not that something failed.
func TestATextThatIsTooLongIsSaid(t *testing.T) {
	r := newTogether(t, newHeldKeys(), withClipboard)
	s := r.clipWindow(plss.RightsClipboard)
	r.h.clip.long.Store(true)
	if res := s.answer(input.Event{Kind: input.KindClipGet}); res != input.ClipTooLong {
		t.Errorf("%v", res)
	}
	r.h.clip.long.Store(false)
	r.h.clip.set("short")
	if text, _ := s.get(0); text != "short" {
		t.Errorf("after it: %q", text)
	}
	close(r.stop)
	r.end(ExitStopped)
}

// End session while a copy or a paste hangs: the worker's word that it let go is heard, nothing stays down, and
// no text goes out.
func TestEndSessionWhileTheClipboardHangs(t *testing.T) {
	for _, e := range []input.Event{{Kind: input.KindClipGet}, {Kind: input.KindClipPut, Units: []uint16{65}}} {
		k := newHeldKeys()
		r := newTogether(t, k, withClipboard)
		hang := make(chan struct{})
		r.h.clip.hang = hang
		r.named = plss.RightsClipboard
		s := r.holding(k)
		s.gate = input.NewGate(r.sess, input.IngestKey(r.key), input.RightInput|input.RightClipToPC|input.RightClipFromPC)
		s.send(e)
		for i := 0; r.h.clip.starts.Load() == 0; i++ {
			if i > 500 {
				t.Fatal("no helper started")
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // it is in the call that hangs
		r.press()
		took := r.end(ExitPersonEnd)
		if got := k.held(); got != "map[]" || strings.Contains(r.h.log(), "did not say") || took > time.Second {
			t.Errorf("kind %v: it took %s, still down: %s\n%s", e.Kind, took, got, r.h.log())
		}
		close(hang)
		r.h.clip.gone(t)
	}
}
