// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
	"github.com/proxylinkadmin/proxylink-stream/input"
)

// The service's side of the helper pipe against a HOSTILE
// helper (the user owns the helper process and can duplicate its stdout).
// The service runs as LocalSystem, unrestricted, so whatever the helper
// writes must end in exactly one of: the answer to the request it asked,
// copied byte for byte within its budget; the helper's own refusal; or the
// helper ended. Never a hang past the wait, never a large allocation, never
// another request's answer.

const hostileWait = 80 * time.Millisecond

// Modes of the hostile helper.
const (
	hRaw     = iota // writes its bytes without reading the request (a squatter), then holds the pipe
	hAnswer         // reads the request, answers with ITS id: type and body from the bytes
	hWrongID        // the same with a guessed id (the next id, as nextID++ used to give)
	hFlood          // a proper answer, then its bytes over and over
	hHalf           // a header (length from its bytes), part of a payload, then silence
	hDie            // reads the request and exits
	hostileModes
)

type outcome struct {
	res     input.Result
	body    []byte
	killed  uint64
	elapsed time.Duration
}

// runHostile: one clipboard request (put or get) against a helper in mode.
func runHostile(t *testing.T, get bool, mode byte, data []byte) outcome {
	t.Helper()
	f := newFx(t)
	f.srv.HelperTimeout = hostileWait
	f.startFor(t, grant.View|grant.Input|grant.ClipToPC|grant.ClipFromPC, f.now.Add(time.Minute))
	f.plat.helper = func(r io.Reader, w io.Writer) {
		hold := func() { _, _ = io.Copy(io.Discard, r) } // silent until the service closes our stdin
		raw := func(typ byte, p []byte) {
			h := []byte{typ, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
			_, _ = w.Write(append(h, p...))
		}
		switch mode % hostileModes {
		case hRaw:
			_, _ = w.Write(data)
			hold()
			return
		case hHalf:
			var n [4]byte
			copy(n[:], data)
			_, _ = w.Write(append([]byte{TAnswer}, n[:]...))
			if len(data) > 4 {
				_, _ = w.Write(data[4:])
			}
			hold()
			return
		}
		_, p, err := ReadFrame(r, 1<<20)
		if err != nil || len(p) < 4 {
			return
		}
		id := append([]byte(nil), p[:4]...)
		switch mode % hostileModes {
		case hDie:
			return
		case hWrongID:
			binary.BigEndian.PutUint32(id, binary.BigEndian.Uint32(id)+1)
		}
		typ, rest := answerOf(data)
		raw(typ, append(id, rest...))
		if mode%hostileModes == hFlood {
			for i := 0; i < 50; i++ {
				if _, err := w.Write(data); err != nil {
					return
				}
			}
		}
		hold()
	}
	t0 := time.Now()
	var o outcome
	if get {
		o.res, o.body = f.srv.Handle(TClipGet, nil)
	} else {
		o.res, o.body = f.srv.Handle(TClipPut, unitsBytes([]uint16{'a', 'b'}))
	}
	o.elapsed = time.Since(t0)
	f.srv.mu.Lock()
	o.killed = f.srv.Counts.HelperKilled
	f.srv.mu.Unlock()
	return o
}

// answerOf: the answer frame a hostile helper makes of its bytes: an even
// first byte means type 'a', an odd one that byte as the type; the rest is
// result | body.
func answerOf(data []byte) (byte, []byte) {
	if len(data) == 0 {
		return TAnswer, nil
	}
	typ := byte(TAnswer)
	if data[0]&1 == 1 {
		typ = data[0]
	}
	return typ, data[1:]
}

// expect: what the service must answer, computed from the rules alone.
func expect(get bool, mode byte, data []byte) (res input.Result, body []byte, kill bool) {
	m := mode % hostileModes
	if m != hAnswer && m != hFlood {
		return input.ClipFailed, nil, true
	}
	typ, rest := answerOf(data)
	budget := 0
	if get {
		budget = clipHead + 2*input.MaxClipUnits
	}
	if typ != TAnswer || len(rest) < 1 || 4+len(rest) > 5+clipHead+2*input.MaxClipUnits {
		return input.ClipFailed, nil, true
	}
	b := rest[1:]
	if len(b) > budget || len(b)%2 != 0 {
		return input.ClipFailed, nil, true
	}
	if input.Result(rest[0]) == input.ClipTooLong && get && (len(b) == 0 || len(b) == clipHead) {
		return input.ClipTooLong, b, false // the page asks for the long text then; the clipboard's number is beside it
	}
	if input.Result(rest[0]) != input.Applied {
		return input.ClipFailed, nil, false
	}
	if !get {
		return input.Applied, nil, false
	}
	return input.Applied, b, false
}

func checkHostile(t *testing.T, get bool, mode byte, data []byte) {
	t.Helper()
	o := runHostile(t, get, mode, data)
	wr, wb, wk := expect(get, mode, data)
	if o.res != wr || !bytes.Equal(o.body, wb) || (o.killed > 0) != wk {
		t.Fatalf("get=%v mode=%d data=%x: got %s body %d bytes killed %d; want %s body %d bytes killed %v",
			get, mode%hostileModes, trimHex(data), o.res, len(o.body), o.killed, wr, len(wb), wk)
	}
	if o.elapsed > hostileWait+time.Second {
		t.Fatalf("mode %d: the service waited %v (the wait is %v)", mode%hostileModes, o.elapsed, hostileWait)
	}
}

func trimHex(b []byte) []byte {
	if len(b) > 24 {
		return b[:24]
	}
	return b
}

// Named hostile-helper cases.
func TestHostileHelperNamedCases(t *testing.T) {
	ok := append([]byte{0, byte(input.Applied)}, 0, 'h', 0, 'i')
	big := make([]byte, 5)
	big[0] = TAnswer
	binary.BigEndian.PutUint32(big[1:], 1<<31)
	for _, c := range []struct {
		name string
		get  bool
		mode byte
		data []byte
	}{
		{"an honest answer (get)", true, hAnswer, ok},
		{"an honest answer (put, no body)", false, hAnswer, []byte{0, byte(input.Applied)}},
		{"its own refusal", true, hAnswer, []byte{0, byte(input.ClipFailed)}},
		{"too long", true, hAnswer, []byte{0, byte(input.ClipTooLong)}},
		{"too long, with the number", true, hAnswer, []byte{0, byte(input.ClipTooLong), 0, 0, 0, 7}},
		{"too long, with a text", true, hAnswer, []byte{0, byte(input.ClipTooLong), 0, 0, 0, 7, 0, 'x'}},
		{"too long, to a put", false, hAnswer, []byte{0, byte(input.ClipTooLong)}},
		{"L5a an unasked answer frame", true, hRaw, append([]byte{TAnswer, 0, 0, 0, 7, 0, 0, 0, 1, byte(input.Applied)}, 0, 'x')},
		{"L5b an answer for a guessed id", true, hWrongID, ok},
		{"L5c a length of 2^31", true, hRaw, big},
		{"a length of 2^31 after the request", true, hHalf, []byte{0x80, 0, 0, 0}},
		{"a body on a put (budget 0)", false, hAnswer, append([]byte{0, byte(input.Applied)}, 0, 'x')},
		{"an odd body", true, hAnswer, []byte{0, byte(input.Applied), 'x'}},
		{"over the get budget", true, hAnswer, append([]byte{0, byte(input.Applied)}, make([]byte, clipHead+2*input.MaxClipUnits+2)...)},
		{"exactly the get budget", true, hAnswer, append([]byte{0, byte(input.Applied)}, make([]byte, clipHead+2*input.MaxClipUnits)...)},
		{"another frame type", true, hAnswer, append([]byte{'P', byte(input.Applied)}, 0, 'x')},
		{"no result byte", true, hAnswer, []byte{0}},
		{"a half frame then silence", true, hHalf, []byte{0, 0, 0, 9, 1, 2}},
		{"silence", true, hRaw, nil},
		{"it dies", true, hDie, nil},
		{"a proper answer then a flood", true, hFlood, ok},
	} {
		t.Run(c.name, func(t *testing.T) { checkHostile(t, c.get, c.mode, c.data) })
	}
}

// A fixed-seed sweep, so plain `go test` covers more than the seeds.
func TestHostileHelperSweep(t *testing.T) {
	rnd := rand.New(rand.NewSource(839))
	for i := 0; i < 200; i++ {
		n := rnd.Intn(40)
		if rnd.Intn(10) == 0 {
			n = rnd.Intn(clipHead + 2*input.MaxClipUnits + 16)
		}
		d := make([]byte, n)
		rnd.Read(d)
		if len(d) > 1 && rnd.Intn(2) == 0 {
			d[0] &^= 1 // type 'a' half of the time
			d[1] = byte(input.Applied)
		}
		checkHostile(t, rnd.Intn(2) == 0, byte(rnd.Intn(hostileModes)), d)
	}
}

func FuzzHostileHelper(f *testing.F) {
	f.Add(true, byte(hAnswer), []byte{0, byte(input.Applied), 0, 'h'})
	f.Add(false, byte(hAnswer), []byte{0, byte(input.Applied), 0, 'h'})
	f.Add(true, byte(hRaw), []byte{TAnswer, 0x80, 0, 0, 0})
	f.Add(true, byte(hWrongID), []byte{0, byte(input.Applied)})
	f.Add(true, byte(hHalf), []byte{0, 0, 0, 9, 1})
	f.Add(true, byte(hFlood), []byte{0, byte(input.Applied), 0, 'x'})
	f.Fuzz(func(t *testing.T, get bool, mode byte, data []byte) { checkHostile(t, get, mode, data) })
}

// countingReader: how many bytes ReadFrame took.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += n; return n, err }

// ReadFrame never reads (or allocates) past a header that announces more
// than max, and gives exactly what it announced otherwise.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{TAnswer, 0x80, 0, 0, 0}, uint32(5+clipHead+2*input.MaxClipUnits))
	f.Add([]byte{TAnswer, 0, 0, 0, 2, 1, 2, 3}, uint32(2))
	f.Add([]byte{TAnswer, 0, 0, 0, 3, 1}, uint32(10))
	f.Add([]byte{TAnswer, 0, 0}, uint32(10))
	f.Fuzz(func(t *testing.T, data []byte, max uint32) {
		m := int(max % (MaxPayload + 100))
		c := &countingReader{r: bytes.NewReader(data)}
		typ, p, err := ReadFrame(c, m)
		if len(data) < 5 {
			if err == nil {
				t.Fatal("a frame from fewer than 5 bytes")
			}
			return
		}
		n := int(binary.BigEndian.Uint32(data[1:5]))
		if n > m || n > MaxPayload {
			if !errors.Is(err, ErrFrame) || c.n != 5 || p != nil {
				t.Fatalf("announced %d over %d: err %v, read %d bytes, payload %d", n, m, err, c.n, len(p))
			}
			return
		}
		if len(data) < 5+n {
			if err == nil {
				t.Fatal("a short payload was taken as whole")
			}
			return
		}
		if err != nil || typ != data[0] || !bytes.Equal(p, data[5:5+n]) || c.n != 5+n {
			t.Fatalf("a whole frame: %v typ %q read %d", err, typ, c.n)
		}
	})
}

// Found by the sweep above: a helper that never reads its stdin held the
// service's write of the request, and the worker's whole pipe behind it, for
// ever. Now the write is bounded by the same wait and the helper is ended;
// the next request (Ctrl+Alt+Del) is answered.
func TestAHelperThatNeverReadsCannotHoldTheService(t *testing.T) {
	f := newFx(t)
	f.srv.HelperTimeout = hostileWait
	f.startFor(t, grant.View|grant.Input|grant.ClipToPC, f.now.Add(time.Minute))
	f.plat.helper = func(r io.Reader, w io.Writer) { select {} } // reads nothing, writes nothing, never ends
	big := make([]uint16, input.MaxClipUnits)
	for i := range big {
		big[i] = 'a'
	}
	done := make(chan input.Result, 1)
	go func() { r, _ := f.srv.Handle(TClipPut, unitsBytes(big)); done <- r }()
	select {
	case r := <-done:
		if r != input.ClipFailed {
			t.Fatalf("put to a helper that never reads: %s", r)
		}
	case <-time.After(hostileWait + 2*time.Second):
		t.Fatal("the service is still writing to a helper that never reads")
	}
	if r, _ := f.srv.Handle(TSAS, nil); r != input.Applied {
		t.Fatalf("the next request after it: %s", r)
	}
}
