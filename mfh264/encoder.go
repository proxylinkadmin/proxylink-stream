// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package mfh264

import "errors"

// ErrUnsupported is returned by New on anything but Windows.
var ErrUnsupported = errors.New("mfh264: only built for Windows")

// Options are the choices of this encoder that media.EncoderConfig does not have.
type Options struct {
	// SoftwareOnly skips the hardware encoders.
	SoftwareOnly bool
	// IntraRefreshValue is what CODECAPI_AVEncVideoGradualIntraRefresh is set
	// to when the config asks for a periodic refresh (RefreshPeriod > 0).
	// 0 means: do NOT ask for it. Measured on a test VM:
	// Microsoft's software "H264 Encoder MFT" on Server 2022 ACCEPTS the
	// property set to 1 (S_OK) and then dies inside its first ProcessInput
	// with an integer divide by zero (exception 0xc0000094), taking the whole
	// process with it. What the numbers mean is still not known; until an
	// encoder is shown to use it, the H.264 path asks for no refresh.
	IntraRefreshValue uint32

	// Key-frame size controls. Microsoft's encoder has no "at most N
	// bytes for a key frame" (108 to 266 kB at 1080p). These are the
	// knobs it does have; each is recorded in Settings with its HRESULT and
	// only a measurement says what it does. 0 / "" = not asked.
	//
	// BufferMs: AVEncCommonBufferSize (the VBV buffer, in bits) = the mean
	// bitrate x BufferMs. A small buffer leaves a CBR rate control no room
	// for a large frame.
	BufferMs int
	// MinQP / MaxQP: AVEncVideoMinQP / AVEncVideoMaxQP.
	MinQP, MaxQP uint32
	// RateMode: "cbr" (default) or "lowdelayvbr".
	RateMode string
	// KeyAtKbps: when a key frame is asked for, the mean bitrate (and the
	// buffer with it) is set to this for that one frame and put back for
	// the next: the rate control then gives the key frame a small budget.
	KeyAtKbps int

	// Per-frame size controls. 0 / false = not asked.
	//
	// RateMode also takes "pcvbr" (PeakConstrainedVBR, drained at MaxRatePct
	// of the mean), "uvbr" and "quality" (QP from Quality / EncodeQP).
	// MaxRatePct: AVEncCommonMaxBitRate = mean x MaxRatePct / 100, set again
	// on every rate change.
	MaxRatePct int
	// Quality: AVEncCommonQuality (0-100), only read in "quality" mode.
	Quality uint32
	// QualityVsSpeed: AVEncCommonQualityVsSpeed (0-100) when QVSSet.
	QualityVsSpeed uint32
	QVSSet         bool
	// EncodeQP: AVEncVideoEncodeQP (default QP in bits 0-15), static.
	EncodeQP uint32
	// FrameQP: set AVEncVideoEncodeFrameTypeQP (I and P) before each frame
	// from Encoder.SetFrameQP; the documented "dynamic" QP property.
	FrameQP bool

	// CutGuard: before each frame the encoder compares the picture
	// with the previous one (luma, every 4th pixel of every 4th row). For a
	// scene cut (mean absolute difference over CutMAD), the first frame and
	// a forced key frame it raises AVEncVideoMinQP to the QP at which the
	// frame should fit CutCapMs of the current bitrate, and puts MinQP back
	// on the next frame. The QP comes from size ~ K x 2^(-QP/6), K learnt
	// from the guarded frames themselves (the largest seen, so it errs high).
	// Microsoft's CBR control does not see a cut coming: a test measured
	// scene-cut P-frames at QP 16-18 and up to 326 kB at 2.7 Mbit/s.
	CutGuard bool
	CutMAD   float64 // 0 = 10
	CutCapMs int     // 0 = 100

	// OwnRC: Quality mode, and our rate control (ownrc.go) sets
	// AVEncVideoEncodeQP before every frame so that no frame is larger than
	// CutCapMs of the current bitrate, as far as its size model can tell.
	// CutMAD is its scene-cut threshold. Replaces RateMode, EncodeQP, CutGuard.
	OwnRC bool
	// RCRiskPct: the share of a cut (percent) a P-frame may risk (0 = 25);
	// RCStartPct: the first frame's share of the cap (percent, 0 = 90).
	RCRiskPct, RCStartPct int

	// Slices: "one" asks for ONE slice per frame, "" leaves the
	// encoder's own choice (as before). A slice is one NAL unit, and the
	// packetizer sends every NAL unit in its own packet(s), so a still frame
	// cut into 15 slices costs 15 packets where one slice costs 1.
	// How "one" asks (each attempt and its HRESULT is in Stats.Settings):
	//   - CODECAPI_AVEncSliceControlMode = 2 (size in macroblock rows) and
	//     CODECAPI_AVEncSliceControlSize = the frame's macroblock rows,
	//     ceil(H/16): one slice. Both are documented as Windows 8.1
	//     properties of CERTIFIED HARDWARE encoders; the software encoder's
	//     page does not list them (learn.microsoft.com, h-264-video-encoder).
	//   - on the software encoder, also CODECAPI_AVEncNumWorkerThreads =
	//     Threads (1 when Threads is 0): its page says that in low-latency
	//     mode "slices are encoded in parallel. Each slice is encoded on a
	//     different thread." One thread for one slice is our INFERENCE from
	//     that sentence; Stats.Slices says whether it held.
	Slices string
	// Threads: CODECAPI_AVEncNumWorkerThreads (0-16 on the software encoder,
	// 0 = the encoder chooses). 0 here = not asked, except that Slices "one"
	// on the software encoder asks for 1.
	Threads uint32

	// Logf (may be nil) gets one line before each step of a transform's
	// teardown, so a crash during it names the step in worker.log.
	// Not sent to the encoder host (enchost): the child sets its own.
	Logf func(format string, args ...any) `json:"-"`
}

// Setting is the outcome of one attempt to set one encoder property.
type Setting struct {
	Name    string
	Tried   bool
	HRESULT uint32 // 0 = accepted
}

// Stats is what the encoder counted and what it found out about the machine.
type Stats struct {
	Name         string // "mf-h264-hw" or "mf-h264-sw"
	FriendlyName string // the transform's own name, e.g. "H264 Encoder MFT"
	Async        bool   // event-driven transform (every hardware encoder)
	// HardwareTried: hardware transforms that were tried and given up, each
	// with the step that failed, in words.
	HardwareTried []string
	// FellBackMidStream: times a hardware encoder failed after it had started
	// and the software one took over inside the session.
	FellBackMidStream uint64
	Settings          []Setting // every ICodecAPI property we tried, with its HRESULT
	// IntraRefresh: Supported is the encoder's answer to IsSupported; Accepted
	// is SetValue returning success. Accepted does not prove the encoder then
	// refreshes: only a decoded stream with a dropped frame shows that.
	IntraRefresh struct {
		Asked, Supported, Accepted bool
		HRESULT                    uint32
		Value                      uint32
	}
	FramesIn, FramesOut uint64
	Unchanged           uint64 // pictures that say "nothing changed", made without the encoder (unchanged.go)
	TouchUps            uint64 // times a settled picture was due to go in once more (settled.go)
	UnchangedNot        string // why none is made, "" while they can be
	Dropped             uint64 // pictures the encoder was not ready to take
	KeyFrames           uint64
	LastKeyBytes        int // size of the newest key frame
	MaxKeyBytes         int // the largest key frame so far
	// OverKeyMax counts key frames larger than EncoderConfig.KeyMaxBytes.
	// Media Foundation has no "at most N bytes for a key frame": this encoder
	// cannot keep that promise, it can only count. The pacer has to spread
	// such a frame.
	OverKeyMax uint64
	// LastQP: the QP the encoder stamped on the newest output sample
	// (MFSampleExtension_VideoEncodeQP, low 16 bits), -1 = it did not.
	LastQP     int
	FrameQPSet uint64 // AVEncVideoEncodeFrameTypeQP calls accepted
	FrameQPErr uint64 // and refused
	// CutGuard: frames guarded, MinQP changes refused, the newest frame's
	// difference and the floor it was given (0 = none), the learnt K.
	Guarded     uint64
	GuardErr    uint64
	LastMAD     float64
	LastChanged float64 // share of 16x16 blocks changed (OwnRC)
	LastFloor   int
	GuardK      float64
	OverCap     uint64 // frames larger than CutCapMs of the bitrate they were made at (CutGuard only)
	MaxBytes    int    // the largest frame of any kind
	DynSet      uint64 // SetDynamic properties accepted
	DynErr      uint64 // and refused
	// OwnRC: QP changes refused, frames planned as cuts, the newest frame's
	// planned QP and target bytes.
	RCErr             uint64
	RCCuts            uint64
	RCQP              int
	RCTarget          int
	ConvertedToAnnexB uint64 // access units that arrived length-prefixed
	HeadersAdded      uint64 // IDRs that arrived without SPS/PPS
	UnknownFormat     uint64 // access units that were neither form
	LastError         string
	// LastTeardown: how the last transform's end went (teardown.go).
	LastTeardown string
	// Slices: coded slices (NAL types 1 and 5) per output frame,
	// counted on what the encoder handed out. Last and Max of the newest and
	// largest frame; One and Many count frames with exactly one and with more.
	Slices struct {
		Asked     string
		Rows      uint32 // the macroblock rows asked for, ceil(H/16)
		Threads   uint32 // the worker threads asked for, 0 = not asked
		Last, Max int
		One, Many uint64
		NonSlice  uint64 // NAL units that are not slices (SPS, PPS, SEI, AUD)
	}
}
