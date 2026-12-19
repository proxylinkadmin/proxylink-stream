// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import (
	"fmt"
	"time"
)

// The end of an encoder transform. Written portable so its ORDER is
// tested on Linux; encoder_windows.go supplies the Media Foundation calls.
//
// Why it is its own sequence: on a test PC (RTX 3070 Ti) the worker died
// with 0xC0000005 at 5 of 6 ends of a session with NVIDIA's asynchronous
// H.264 transform, never with Microsoft's synchronous one. The old close sent
// END_OF_STREAM, END_STREAMING and FLUSH, released our three pointers, and the
// Encoder then called MFShutdown and CoUninitialize on its thread. It never
// drained, never called IMFShutdown::Shutdown (which Microsoft requires every
// asynchronous MFT to implement) nor IMFActivate::ShutdownObject (which
// Microsoft says the caller of ActivateObject must call), and CoUninitialize
// "unloads all DLLs loaded by the thread". An asynchronous transform runs
// threads of its own; tearing the platform and its DLL down under them is the
// inferred cause.
//
// Microsoft's documented order, as built here:
//  1. stop feeding: the caller makes no more ProcessInput (Encoder.closed);
//  2. MFT_MESSAGE_NOTIFY_END_OF_STREAM, then MFT_MESSAGE_COMMAND_DRAIN;
//  3. take events until METransformDrainComplete: one ProcessOutput for each
//     METransformHaveOutput (its picture is thrown away), METransformNeedInput
//     ignored (the MFT should send none while draining), MEError ends it;
//     bounded by drainWait. On timeout or error: MFT_MESSAGE_COMMAND_FLUSH;
//  4. MFT_MESSAGE_NOTIFY_END_STREAMING;
//  5. IMFShutdown::Shutdown (the MFT shuts its event queue down);
//  6. release our ICodecAPI, event generator and transform pointers;
//  7. IMFActivate::ShutdownObject, then release the activation object.
// A synchronous transform has no events: 2 is END_OF_STREAM only, 3 is a
// FLUSH. Media Foundation and COM themselves are NOT shut down any more: they
// live on one thread for the life of the process (mfthread_windows.go).

// Event types, as Media Foundation numbers them (checked against mingw-w64 by
// tools/vtblcheck through winabi; encoder_windows.go asserts they are equal).
const (
	evError         = 1
	evNeedInput     = 601
	evHaveOutput    = 602
	evDrainComplete = 603
)

// drainWait bounds the wait for METransformDrainComplete. A low-delay encoder
// holds a frame or two; half a second is many frame times and short enough
// that a session's end is not felt.
const drainWait = 500 * time.Millisecond

// teardownOps are the calls the sequence makes. Every method reports what
// happened; none may panic. ok=false from nextEvent means "no event yet".
type teardownOps interface {
	eventDriven() bool
	endOfStream() error
	drain() error
	nextEvent() (typ, status uint32, ok bool, err error)
	pullDiscard() error
	flush() error
	endStreaming() error
	shutdown() error // IMFShutdown::Shutdown; nil when the transform has none
	release()        // our three interface pointers
	shutdownObject() error
	releaseActivate()
}

// teardownResult says how the end went, for the log and the stats.
type teardownResult struct {
	Drained   bool // METransformDrainComplete arrived
	TimedOut  bool
	Outputs   int // ProcessOutput calls made while draining
	NeedInput int // METransformNeedInput seen while draining (should be 0)
	Waited    time.Duration
	Flushed   bool
	Errors    []string
}

func (r teardownResult) String() string {
	return fmt.Sprintf("drained=%v timed_out=%v outputs=%d need_input=%d waited=%s flushed=%v errors=%q",
		r.Drained, r.TimedOut, r.Outputs, r.NeedInput, r.Waited.Round(time.Millisecond), r.Flushed, r.Errors)
}

// teardown runs the sequence. logf (may be nil) gets one line BEFORE each step
// that calls into the transform, so a crash inside a step leaves the name of
// the step as the last line of worker.log. now and sleep are the clock (tests
// give a fake one).
func teardown(o teardownOps, logf func(string, ...any), now func() time.Time, sleep func(time.Duration)) teardownResult {
	say := func(f string, a ...any) {
		if logf != nil {
			logf("mf teardown: "+f, a...)
		}
	}
	var r teardownResult
	note := func(step string, err error) {
		if err != nil {
			r.Errors = append(r.Errors, step+": "+err.Error())
		}
	}
	if o.eventDriven() {
		say("end of stream, drain")
		note("end of stream", o.endOfStream())
		derr := o.drain()
		note("drain", derr)
		if derr == nil {
			start := now()
		loop:
			for {
				typ, status, ok, err := o.nextEvent()
				if err != nil {
					note("event", err)
					break
				}
				if !ok {
					if now().Sub(start) >= drainWait {
						r.TimedOut = true
						break
					}
					sleep(time.Millisecond)
					continue
				}
				switch typ {
				case evHaveOutput:
					r.Outputs++
					if err := o.pullDiscard(); err != nil {
						note("output while draining", err)
						break loop
					}
				case evNeedInput:
					r.NeedInput++
				case evDrainComplete:
					r.Drained = true
					break loop
				case evError:
					note("error event", fmt.Errorf("HRESULT 0x%08X", status))
					break loop
				}
			}
			r.Waited = now().Sub(start)
		}
		if !r.Drained {
			say("not drained (%v), flush", r.Errors)
			note("flush", o.flush())
			r.Flushed = true
		} else {
			say("drained after %d outputs in %s", r.Outputs, r.Waited.Round(time.Millisecond))
		}
	} else {
		say("end of stream, flush (synchronous)")
		note("end of stream", o.endOfStream())
		note("flush", o.flush())
		r.Flushed = true
	}
	say("end streaming")
	note("end streaming", o.endStreaming())
	say("shutdown")
	note("shutdown", o.shutdown())
	say("release")
	o.release()
	say("activate shutdown")
	note("activate shutdown", o.shutdownObject())
	o.releaseActivate()
	say("done: %s", r)
	return r
}
