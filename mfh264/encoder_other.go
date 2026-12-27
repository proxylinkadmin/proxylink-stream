// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package mfh264

import (
	"time"

	"github.com/proxylinkadmin/proxylink-stream/media"
)

// Doing: no Media Foundation, no word.
func Doing() (string, time.Time) { return "", time.Time{} }

// Encoder exists on every platform so that the rest of the streamer builds;
// off Windows it cannot be made.
type Encoder struct{}

// New always fails off Windows.
func New(media.EncoderConfig, Options) (*Encoder, error) { return nil, ErrUnsupported }

func (*Encoder) Codec() media.Codec                               { return media.H264 }
func (*Encoder) Name() string                                     { return "mf-h264-none" }
func (*Encoder) Encode(*media.Frame) (*media.EncodedFrame, error) { return nil, ErrUnsupported }
func (*Encoder) SetBitrate(int)                                   {}
func (*Encoder) RequestKeyFrame()                                 {}
func (*Encoder) Close() error                                     { return nil }
func (*Encoder) Stats() Stats                                     { return Stats{} }
func (*Encoder) IntraRefreshAccepted() bool                       { return false }
func (*Encoder) SetFrameQP(int)                                   {}
func (*Encoder) SetDynamic(string, uint64)                        {}

var _ media.Encoder = (*Encoder)(nil)
