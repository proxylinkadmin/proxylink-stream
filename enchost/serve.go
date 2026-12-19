// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Open is the first message, worker to child.
type Open struct {
	Cfg media.EncoderConfig `json:"cfg"`
	// Opt is the encoder's own options, passed through as the worker wrote
	// them (mfh264.Options for H.264). The child's OpenFunc decodes it.
	Opt json.RawMessage `json:"opt"`
}

// Opened is the child's answer to Open.
type Opened struct {
	Name  string `json:"name"`
	Codec string `json:"codec"`
	Err   string `json:"err,omitempty"`
}

// OpenFunc opens the encoder inside the child. stats (may be nil) returns the
// encoder's own counters, sent to the worker as JSON.
type OpenFunc func(cfg media.EncoderConfig, opt json.RawMessage) (enc media.Encoder, stats func() any, err error)

// StatsEvery: the child sends its counters after the first frame and then
// after every StatsEvery-th (about once a second at 30 frames a second).
const StatsEvery = 30

// Serve is the child's whole life: Open, then frames until Close or the end
// of its input. It returns nil after Close (the encoder was closed) and after
// the end of input (the worker is gone: the encoder is NOT closed, the
// process is about to exit and Windows takes everything back).
func Serve(r io.Reader, w io.Writer, open OpenFunc) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	send := func(t byte, parts ...[]byte) error {
		if err := Write(bw, t, parts...); err != nil {
			return err
		}
		return bw.Flush()
	}
	fail := func(err error) error {
		_ = send(MsgFail, []byte(trimText(err.Error())))
		return err
	}
	t, p, buf, err := Read(r, nil, MsgOpen)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	_ = t
	var o Open
	if err := json.Unmarshal(p, &o); err != nil {
		return fail(fmt.Errorf("enchost: open: %w", err))
	}
	c := o.Cfg
	if c.W <= 0 || c.H <= 0 || c.W > MaxSide || c.H > MaxSide || c.W%2 != 0 || c.H%2 != 0 {
		return fail(fmt.Errorf("enchost: open: bad size %dx%d", c.W, c.H))
	}
	enc, stats, err := open(c, o.Opt)
	if err != nil {
		b, _ := json.Marshal(Opened{Err: trimText(err.Error())})
		_ = send(MsgOpened, b)
		return err
	}
	b, _ := json.Marshal(Opened{Name: enc.Name(), Codec: string(enc.Codec())})
	if err := send(MsgOpened, b); err != nil {
		return err
	}
	sendStats := func() error {
		if stats == nil {
			return nil
		}
		b, err := json.Marshal(stats())
		if err != nil || len(b) > MaxText {
			return nil // counters are a nicety, never a reason to stop
		}
		return send(MsgStats, b)
	}
	f := &media.Frame{}
	var hdr [OutHeaderLen]byte
	for n := 0; ; n++ {
		t, p, buf, err = Read(r, buf, MsgFrame, MsgClose)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if t == MsgClose {
			return enc.Close()
		}
		fh, planes, err := ParseFrame(p)
		if err != nil {
			return fail(err)
		}
		if fh.W != c.W || fh.H != c.H {
			return fail(fmt.Errorf("enchost: picture %dx%d, opened for %dx%d", fh.W, fh.H, c.W, c.H))
		}
		if fh.BitrateBps > 0 {
			enc.SetBitrate(fh.BitrateBps)
		}
		if fh.Key {
			enc.RequestKeyFrame()
		}
		ys, cs := fh.W*fh.H, (fh.W/2)*(fh.H/2)
		*f = media.Frame{W: fh.W, H: fh.H, StrideY: fh.W, StrideC: fh.W / 2,
			Y: planes[:ys:ys], U: planes[ys : ys+cs : ys+cs], V: planes[ys+cs:],
			Captured: time.Unix(0, fh.CapturedNs)}
		ef, err := enc.Encode(f)
		if err != nil {
			return fail(err)
		}
		oh := OutHeader{Seq: fh.Seq, CapturedNs: fh.CapturedNs}
		var data []byte
		if ef == nil || len(ef.Data) == 0 {
			oh.None = true
		} else {
			oh.Key, data = ef.Key, ef.Data
			if len(data) > MaxOut {
				return fail(fmt.Errorf("enchost: access unit of %d bytes", len(data)))
			}
			if !ef.Captured.IsZero() {
				oh.CapturedNs = ef.Captured.UnixNano()
			}
		}
		oh.Put(hdr[:])
		if err := send(MsgOut, hdr[:], data); err != nil {
			return err
		}
		if n%StatsEvery == 0 {
			if err := sendStats(); err != nil {
				return err
			}
		}
	}
}

func trimText(s string) string {
	if len(s) > 1024 {
		return s[:1024]
	}
	return s
}
