// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package pcready

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// ProbeFrames: how many synthetic pictures the encoder is given before "it gave nothing" (an
// encoder may hold its first pictures back). ProbeW x ProbeH: an ordinary size every encoder
// takes; the screen's own size is not known without opening the screen.
const (
	ProbeFrames = 30
	ProbeW      = 1280
	ProbeH      = 720
)

// EncoderProbe: check 3. open is the session's own NewEncoder (so the hardware encoder's child
// process, its breaker and its software fallback are the ones a session would get); next gives
// synthetic pictures (package synth; NEVER the screen). One encoded frame is enough; it and the
// encoder are thrown away. On one OS thread, as a session's capture loop is.
func EncoderProbe(open func(media.EncoderConfig) (media.Encoder, error), next func() (*media.Frame, error), cfg media.EncoderConfig) func() error {
	return func() (err error) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("the encoder check panicked: %v", r)
			}
		}()
		enc, err := open(cfg)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		if enc == nil {
			return errors.New("open: no encoder")
		}
		defer enc.Close()
		for i := 0; i < ProbeFrames; i++ {
			f, err := next()
			if err != nil || f == nil {
				return fmt.Errorf("synthetic picture: %v", err)
			}
			f.Captured = time.Now()
			ef, err := enc.Encode(f)
			if err != nil {
				return fmt.Errorf("encode (%s): %w", enc.Name(), err)
			}
			if ef != nil && len(ef.Data) > 0 {
				return nil
			}
		}
		return fmt.Errorf("the encoder (%s) gave nothing for %d pictures", enc.Name(), ProbeFrames)
	}
}
