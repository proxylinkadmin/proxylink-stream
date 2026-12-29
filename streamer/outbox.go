// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/input"
	"github.com/proxylinkadmin/proxylink-stream/pcctl"
)

// What the input loop says to the server. A write to the control connection may
// block for pcctl.SessionDead when the uplink is dead and the send buffer is full. The input loop must
// let go of held keys at InputQuiet whatever the network does, so it only puts its words here, and one
// goroutine writes them, in the order they were put.
//
// The queue is bounded. When it is full:
//
//   - input states: of the states of one desktop in a row the first and the newest are kept, each at its
//     own place, and those between them are dropped. So every change of desktop stays, and stays ahead of
//     the answers that follow it (the server's journal is made from those);
//   - clipboard text: a text over maxTexts is not taken, and its request is answered "busy";
//   - answers (acks): never dropped to make room. When there is no room the session is ended.
//
// Answers are lost only when the connection itself fails, which ends the session at once, or takes nothing
// any more at the session's end.
// They are counted (acks_lost) and worker.log says how many.
const (
	maxAcks   = 4096 // answers waiting (the server remembers as many: ingest.MaxKeyLogPending)
	maxStates = 32   // two for each desktop in a row: 16 changes of desktop always fit
	maxTexts  = 4
	ackBatch  = 64 // answers in one message
)

var errAnswersFull = errors.New("the server takes no answers to the input: too many are waiting")

type outMsg struct {
	typ  byte
	p    []byte
	desk string    // an input state's desktop
	key  bool      // ... and a key frame is asked for once it is written
	ack  input.Ack // a clipboard text's answer, written right after it
}

type outbox struct {
	x    *sess
	ctx  context.Context // the person's part of the session
	end  func(error)     // ... and what ends it
	send func(byte, []byte) error
	done chan struct{} // the writer has ended

	mu                  sync.Mutex
	more                *sync.Cond
	q                   []outMsg
	acks, states, texts int  // waiting in q
	closed              bool // nothing more is put; the writer ends when q is empty
	dead                bool // nothing more is written
}

func newOutbox(x *sess, send func(byte, []byte) error) *outbox {
	return newSeatOutbox(x, x.ctx, func(err error) { x.cancel(err) }, send)
}

// newSeatOutbox: one person's. Each has their own queue and writer: one whose answers pile up loses their
// own part of the session. A connection that broke is everybody's.
func newSeatOutbox(x *sess, ctx context.Context, end func(error), send func(byte, []byte) error) *outbox {
	o := &outbox{x: x, ctx: ctx, end: end, send: send, done: make(chan struct{})}
	o.more = sync.NewCond(&o.mu)
	go o.run()
	return o
}

// putAcks: b is copied. No room: the session ends (these are still kept: they are the last ones but the
// end's own).
func (o *outbox) putAcks(b []byte) {
	n := len(b) / input.AckLen
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dead {
		o.x.ic.AcksLost.Add(uint64(n))
		return
	}
	if last := len(o.q) - 1; last >= 0 && o.q[last].typ == pcctl.TypeAck && len(o.q[last].p)+len(b) <= ackBatch*input.AckLen {
		o.q[last].p = append(o.q[last].p, b...)
	} else {
		o.q = append(o.q, outMsg{typ: pcctl.TypeAck, p: append([]byte(nil), b...)})
	}
	if o.acks += n; o.acks > maxAcks {
		o.end(errAnswersFull)
	}
	o.more.Signal()
}

// putHello: what a person who joins hears first, before any word about input.
func (o *outbox) putHello(p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.q = append(o.q, outMsg{typ: pcctl.TypeHello, p: p})
	o.more.Signal()
}

func (o *outbox) putState(p []byte, desk string, key bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dead {
		return
	}
	o.q = append(o.q, outMsg{typ: pcctl.TypeInputState, p: p, desk: desk, key: key})
	if o.states++; o.states > maxStates {
		o.dropOldStatesLocked()
		if o.states > maxStates {
			o.end(errAnswersFull) // that many changes of desktop: none may be dropped
		}
	}
	o.more.Signal()
}

// dropOldStatesLocked: of the states of one desktop in a row the first and the newest stay. The next one
// that stays asks for the key frame that a dropped one would have asked for.
func (o *outbox) dropOldStatesLocked() {
	var at []int // the states' places in q
	for i, m := range o.q {
		if m.typ == pcctl.TypeInputState {
			at = append(at, i)
		}
	}
	drop := make(map[int]bool)
	for k := 1; k < len(at)-1; k++ {
		m, next := o.q[at[k]], &o.q[at[k+1]]
		if o.q[at[k-1]].desk == m.desk && next.desk == m.desk {
			next.key = next.key || m.key
			drop[at[k]] = true
		}
	}
	kept := make([]outMsg, 0, len(o.q))
	for i, m := range o.q {
		if !drop[i] {
			kept = append(kept, m)
		}
	}
	o.q = kept
	o.states -= len(drop)
}

// putText: a clipboard text and the answer that follows it. false: too many are waiting, not taken.
// The writer counts the answer (it is "stopped" when the text may not leave any more).
func (o *outbox) putText(p []byte, a input.Ack) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.texts >= maxTexts && !o.dead {
		return false
	}
	if o.dead {
		o.x.ic.AcksLost.Add(1)
		return true
	}
	o.q = append(o.q, outMsg{typ: pcctl.TypeClipText, p: p, ack: a})
	o.texts++
	o.acks++
	o.more.Signal()
	return true
}

func (o *outbox) next() (outMsg, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.q) == 0 && !o.closed && !o.dead {
		o.more.Wait()
	}
	if o.dead || len(o.q) == 0 {
		return outMsg{}, false
	}
	m := o.q[0]
	o.q = o.q[1:]
	switch m.typ {
	case pcctl.TypeAck:
		o.acks -= len(m.p) / input.AckLen
	case pcctl.TypeInputState:
		o.states--
	case pcctl.TypeClipText:
		o.texts--
		o.acks--
	}
	return m, true
}

func (o *outbox) run() {
	defer close(o.done)
	for {
		m, ok := o.next()
		if !ok {
			return
		}
		switch m.typ {
		case pcctl.TypeHello:
			o.failed(o.send(pcctl.TypeHello, m.p))
		case pcctl.TypeAck:
			o.writeAcks(m.p)
		case pcctl.TypeInputState:
			if o.failed(o.send(pcctl.TypeInputState, m.p)) || !m.key {
				continue
			}
			// The page takes the new picture only from a frame received after this note; a still
			// secure screen (a consent prompt nobody touches) may send none, so the encoder is asked
			// for a key frame now, after the note was written. The hold left "wait" only once the
			// capture had handed out a picture of the new desktop (checkPic in the input loop), so
			// this key frame and every frame after the note show it.
			o.x.ic.HoldKeys.Add(1)
			o.x.a.logf("input: key frame asked for the new picture")
			o.x.forceKey(time.Now())
		case pcctl.TypeClipText:
			o.writeText(m)
		}
	}
}

func (o *outbox) writeAcks(p []byte) {
	n := uint64(len(p) / input.AckLen)
	if o.failed(o.send(pcctl.TypeAck, p)) {
		o.x.ic.AcksLost.Add(n)
		return
	}
	o.x.ic.AcksSent.Add(n)
}

// writeText: the PC's clipboard leaves only while the server is heard and the session runs, asked at the
// last moment there is.
func (o *outbox) writeText(m outMsg) {
	stopped := o.ctx.Err() != nil || o.x.line.silent(time.Now())
	if !stopped {
		err := o.send(pcctl.TypeClipText, m.p)
		if o.failed(err) {
			o.x.ic.AcksLost.Add(1)
			return
		}
		stopped = err != nil // refused before anything was written
	}
	if stopped {
		m.ack.Result, m.ack.N = input.Stopped, 0
		o.x.ic.TextsStopped.Add(1)
	} else {
		o.x.ic.TextsSent.Add(1)
		o.x.ic.ClipBytes.Add(2 * uint64(m.ack.N))
	}
	o.writeAcks(input.AppendAck(nil, m.ack))
}

// failed: the write broke the connection (part of a message may be out, and the cipher's counter has
// moved), so nothing written after it can be read. The session ends at once: when only the uplink is dead,
// input still arrives, and the PC must not go on applying what it cannot answer. A message that pcctl
// itself refuses breaks nothing.
func (o *outbox) failed(err error) bool {
	if err == nil || errors.Is(err, pcctl.ErrFrame) {
		return false
	}
	o.x.cancel(fmt.Errorf("the control connection took no answer: %w", err))
	o.giveUp()
	return true
}

func (o *outbox) giveUp() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.dead = true
	o.x.ic.AcksLost.Add(uint64(o.acks))
	o.q, o.acks, o.states, o.texts = nil, 0, 0, 0
	o.more.Signal()
}

// close: the loop has said its last word. What waits is still written, for as long as one write may
// take; the keys were let go before this.
func (o *outbox) close() {
	o.mu.Lock()
	o.closed = true
	o.more.Signal()
	o.mu.Unlock()
	t := time.NewTimer(pcctl.SessionDead)
	defer t.Stop()
	select {
	case <-o.done:
	case <-t.C:
		o.giveUp()
	}
	if n := o.x.ic.AcksLost.Load(); n > 0 {
		o.x.a.logf("input: %d answers did not reach the server: the control connection took nothing more", n)
	}
}
