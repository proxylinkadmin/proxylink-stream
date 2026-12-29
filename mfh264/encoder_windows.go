// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package mfh264

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/proxylinkadmin/proxylink-stream/doing"
	"github.com/proxylinkadmin/proxylink-stream/media"
	"github.com/proxylinkadmin/proxylink-stream/tools/vtblcheck/winabi"
)

// COMPILED, NEVER RUN. Everything in this file is a sequence of Media
// Foundation calls written from Microsoft's documentation as remembered. The
// slot numbers, struct layouts, GUIDs and constants are checked by the
// compiler against mingw-w64 (tools/vtblcheck); the ORDER of the calls, what
// each encoder accepts, and the whole event-driven path for hardware encoders
// are unproven until a test VM (software) and a PC with a GPU (hardware) run them.

var (
	mfplat                   = windows.NewLazySystemDLL("mfplat.dll")
	ole32                    = windows.NewLazySystemDLL("ole32.dll")
	procMFStartup            = mfplat.NewProc("MFStartup")
	procMFTEnumEx            = mfplat.NewProc("MFTEnumEx")
	procMFCreateMediaType    = mfplat.NewProc("MFCreateMediaType")
	procMFCreateSample       = mfplat.NewProc("MFCreateSample")
	procMFCreateMemoryBuffer = mfplat.NewProc("MFCreateMemoryBuffer")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
	procCoUninitialize       = ole32.NewProc("CoUninitialize")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")
)

const (
	// hwSilentInputs: a hardware encoder that has taken this many pictures
	// and given nothing back is given up for the software one.
	hwSilentInputs = 60
	// asyncNeedInputWait: how long Encode waits for an event-driven encoder
	// to ask for input before it drops the picture.
	asyncNeedInputWait = 100 * time.Millisecond
)

func hrIs(r uintptr, code uint32) bool { return uint32(r) == code }

// mfDoing: the call Media Foundation's one thread (platform, below) is about to make. One for the
// process, like the thread: an encoder that waits for it sees what holds the thread, whoever's it is.
var mfDoing doing.Mark

// Doing: package doing. No lock, never waits.
func (e *Encoder) Doing() (string, time.Time) { return Doing() }

// Doing: the same for an encoder that New has not returned yet.
func Doing() (string, time.Time) { return mfDoing.Get() }

// ---------------------------------------------------------------- transform

// mft is one activated encoder transform. Worker thread only.
type mft struct {
	t, codec, events *winabi.Obj
	act              *winabi.Obj // the activation object it came from: ShutdownObject at the end
	hw, async        bool
	streaming        bool // BEGIN_STREAMING was accepted
	friendly         string
	mftAllocates     bool // the transform brings its own output samples
	outSize          uint32
	seqHdr           []byte
	seqTries         int
	needInput        int
	out              []unit
	inputs, outputs  uint64
}

// The event numbers teardown.go uses are Media Foundation's (compile-time:
// an index out of range here means they differ).
var _ = [1]struct{}{}[evError-winabi.MEError]
var _ = [1]struct{}{}[evNeedInput-winabi.METransformNeedInput]
var _ = [1]struct{}{}[evHaveOutput-winabi.METransformHaveOutput]
var _ = [1]struct{}{}[evDrainComplete-winabi.METransformDrainComplete]

// close ends the transform in Microsoft's order (teardown.go). A
// transform that never began streaming gets only shutdown and release.
func (m *mft) close(logf func(string, ...any)) teardownResult {
	if !m.streaming {
		var r teardownResult
		if err := m.shutdown(); err != nil {
			r.Errors = append(r.Errors, "shutdown: "+err.Error())
		}
		m.release()
		if err := m.shutdownObject(); err != nil {
			r.Errors = append(r.Errors, "activate shutdown: "+err.Error())
		}
		m.releaseActivate()
		return r
	}
	return teardown(m, logf, time.Now, time.Sleep)
}

func (m *mft) msg(id uintptr) error {
	if m.t == nil {
		return errors.New("no transform")
	}
	mfDoing.Set(fmt.Sprintf("mf ProcessMessage %#x", id))
	return m.t.Do(winabi.IMFTransform_ProcessMessage, id, 0)
}

// teardownOps for the real transform. Worker thread only.
func (m *mft) eventDriven() bool   { return m.async && m.events != nil }
func (m *mft) endOfStream() error  { return m.msg(winabi.MFT_MESSAGE_NOTIFY_END_OF_STREAM) }
func (m *mft) drain() error        { return m.msg(winabi.MFT_MESSAGE_COMMAND_DRAIN) }
func (m *mft) flush() error        { return m.msg(winabi.MFT_MESSAGE_COMMAND_FLUSH) }
func (m *mft) endStreaming() error { return m.msg(winabi.MFT_MESSAGE_NOTIFY_END_STREAMING) }

func (m *mft) nextEvent() (typ, status uint32, ok bool, err error) {
	var ev *winabi.Obj
	mfDoing.Set("mf GetEvent")
	r := m.events.Call(winabi.IMFMediaEventGenerator_GetEvent, winabi.MF_EVENT_FLAG_NO_WAIT, uintptr(unsafe.Pointer(&ev)))
	if hrIs(r, winabi.MF_E_NO_EVENTS_AVAILABLE) {
		return 0, 0, false, nil
	}
	if err := winabi.Check(r); err != nil {
		return 0, 0, false, fmt.Errorf("GetEvent: %w", err)
	}
	ev.Call(winabi.IMFMediaEvent_GetType, uintptr(unsafe.Pointer(&typ)))
	ev.Call(winabi.IMFMediaEvent_GetStatus, uintptr(unsafe.Pointer(&status)))
	winabi.Release(&ev)
	return typ, status, true, nil
}

// pullDiscard: the one ProcessOutput a METransformHaveOutput asks for while
// draining; the picture goes nowhere (the session is over).
func (m *mft) pullDiscard() error {
	n := len(m.out)
	_, err := m.pull(false)
	m.out = m.out[:n]
	return err
}

// shutdown: IMFShutdown::Shutdown, which every asynchronous MFT implements
// (Microsoft: "The MFT must shut down its event queue"). A transform without
// the interface (Microsoft's synchronous one may have none) is not an error.
func (m *mft) shutdown() error {
	if m.t == nil {
		return nil
	}
	sd, err := m.t.QueryInterface(&winabi.IID_IMFShutdown)
	if err != nil || sd == nil {
		return nil
	}
	defer winabi.Release(&sd)
	mfDoing.Set("mf Shutdown")
	r := sd.Call(winabi.IMFShutdown_Shutdown)
	if hrIs(r, winabi.MF_E_SHUTDOWN) {
		return nil // already shut down
	}
	return winabi.Check(r)
}

func (m *mft) release() {
	mfDoing.Set("mf release of the transform")
	winabi.Release(&m.events)
	winabi.Release(&m.codec)
	winabi.Release(&m.t)
}

// shutdownObject: "The component that calls ActivateObject [...] is
// responsible for calling ShutdownObject" (IMFActivate, Microsoft).
func (m *mft) shutdownObject() error {
	if m.act == nil {
		return nil
	}
	mfDoing.Set("mf ShutdownObject")
	return m.act.Do(winabi.IMFActivate_ShutdownObject)
}

func (m *mft) releaseActivate() { winabi.Release(&m.act) }

// setProp sets one ICodecAPI property and records how it went.
func (m *mft) setProp(st *Stats, name string, id *winabi.GUID, vt uint16, val uint64) error {
	s := Setting{Name: name}
	var err error
	if m.codec == nil {
		err = errors.New("the transform has no ICodecAPI")
	} else {
		v := winabi.VARIANT{Vt: vt, Val: val}
		mfDoing.Set("mf ICodecAPI SetValue " + name)
		r := m.codec.Call(winabi.ICodecAPI_SetValue, uintptr(unsafe.Pointer(id)), uintptr(unsafe.Pointer(&v)))
		s.Tried, s.HRESULT = true, uint32(r)
		err = winabi.Check(r)
	}
	st.Settings = append(st.Settings, s)
	return err
}

func newMediaType() (*winabi.Obj, error) {
	var ty *winabi.Obj
	r, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&ty)))
	if err := winabi.Check(r); err != nil {
		return nil, fmt.Errorf("MFCreateMediaType: %w", err)
	}
	return ty, nil
}

func setGUID(o *winabi.Obj, key, val *winabi.GUID) error {
	return o.Do(winabi.IMFAttributes_SetGUID, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(val)))
}
func setU32(o *winabi.Obj, key *winabi.GUID, v uint32) error {
	return o.Do(winabi.IMFAttributes_SetUINT32, uintptr(unsafe.Pointer(key)), uintptr(v))
}
func setU64(o *winabi.Obj, key *winabi.GUID, v uint64) error {
	return o.Do(winabi.IMFAttributes_SetUINT64, uintptr(unsafe.Pointer(key)), uintptr(v))
}
func pair(hi, lo int) uint64 { return uint64(uint32(hi))<<32 | uint64(uint32(lo)) }

// videoType fills the attributes input and output type share.
func videoType(ty *winabi.Obj, sub *winabi.GUID, cfg media.EncoderConfig) error {
	for _, err := range []error{
		setGUID(ty, &winabi.MF_MT_MAJOR_TYPE, &winabi.MFMediaType_Video),
		setGUID(ty, &winabi.MF_MT_SUBTYPE, sub),
		setU64(ty, &winabi.MF_MT_FRAME_SIZE, pair(cfg.W, cfg.H)),
		setU64(ty, &winabi.MF_MT_FRAME_RATE, pair(cfg.FPS, 1)),
		setU64(ty, &winabi.MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1)),
		setU32(ty, &winabi.MF_MT_INTERLACE_MODE, winabi.MFVideoInterlace_Progressive),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

// configure takes a freshly activated transform to "streaming".
// The order is the one Microsoft documents for encoders: properties, then the
// OUTPUT type, then the input type.
func (m *mft) configure(cfg media.EncoderConfig, opt Options, st *Stats) error {
	st.Settings = nil
	st.IntraRefresh.Asked, st.IntraRefresh.Supported, st.IntraRefresh.Accepted = false, false, false
	st.IntraRefresh.HRESULT, st.IntraRefresh.Value = 0, 0

	// Attributes: is it event-driven, and unlock it if so.
	var attrs *winabi.Obj
	mfDoing.Set("mf GetAttributes")
	if m.t.Do(winabi.IMFTransform_GetAttributes, uintptr(unsafe.Pointer(&attrs))) == nil && attrs != nil {
		var v uint32
		if attrs.Do(winabi.IMFAttributes_GetUINT32, uintptr(unsafe.Pointer(&winabi.MF_TRANSFORM_ASYNC)), uintptr(unsafe.Pointer(&v))) == nil && v != 0 {
			m.async = true
			if err := setU32(attrs, &winabi.MF_TRANSFORM_ASYNC_UNLOCK, 1); err != nil {
				winabi.Release(&attrs)
				return fmt.Errorf("unlocking the asynchronous transform: %w", err)
			}
		}
		setU32(attrs, &winabi.MF_LOW_LATENCY, 1) // same meaning as the ICodecAPI property below; either may be the one an encoder reads
		winabi.Release(&attrs)
	}
	if m.hw && !m.async {
		// Every hardware encoder is documented as asynchronous; one that says
		// otherwise is driven the synchronous way and that is recorded.
		st.LastError = "hardware transform does not say it is asynchronous; driven synchronously"
	}

	mfDoing.Set("mf QueryInterface ICodecAPI")
	m.codec, _ = m.t.QueryInterface(&winabi.IID_ICodecAPI)
	// Refusals here are recorded, not fatal: encoders differ in what they offer.
	switch opt.RateMode {
	case "lowdelayvbr":
		m.setProp(st, "AVEncCommonRateControlMode=LowDelayVBR", &winabi.CODECAPI_AVEncCommonRateControlMode, winabi.VT_UI4, winabi.EAVEncCommonRateControlMode_LowDelayVBR)
	case "pcvbr":
		m.setProp(st, "AVEncCommonRateControlMode=PeakConstrainedVBR", &winabi.CODECAPI_AVEncCommonRateControlMode, winabi.VT_UI4, winabi.EAVEncCommonRateControlMode_PeakConstrainedVBR)
	case "uvbr":
		m.setProp(st, "AVEncCommonRateControlMode=UnconstrainedVBR", &winabi.CODECAPI_AVEncCommonRateControlMode, winabi.VT_UI4, winabi.EAVEncCommonRateControlMode_UnconstrainedVBR)
	case "quality":
		m.setProp(st, "AVEncCommonRateControlMode=Quality", &winabi.CODECAPI_AVEncCommonRateControlMode, winabi.VT_UI4, winabi.EAVEncCommonRateControlMode_Quality)
	default:
		m.setProp(st, "AVEncCommonRateControlMode=CBR", &winabi.CODECAPI_AVEncCommonRateControlMode, winabi.VT_UI4, winabi.EAVEncCommonRateControlMode_CBR)
	}
	m.setProp(st, "AVEncCommonMeanBitRate", &winabi.CODECAPI_AVEncCommonMeanBitRate, winabi.VT_UI4, uint64(cfg.BitrateBps))
	if opt.MaxRatePct > 0 {
		m.setProp(st, "AVEncCommonMaxBitRate", &winabi.CODECAPI_AVEncCommonMaxBitRate, winabi.VT_UI4, uint64(cfg.BitrateBps)*uint64(opt.MaxRatePct)/100)
	}
	if opt.Quality > 0 {
		m.setProp(st, "AVEncCommonQuality", &winabi.CODECAPI_AVEncCommonQuality, winabi.VT_UI4, uint64(opt.Quality))
	}
	if opt.QVSSet {
		m.setProp(st, "AVEncCommonQualityVsSpeed", &winabi.CODECAPI_AVEncCommonQualityVsSpeed, winabi.VT_UI4, uint64(opt.QualityVsSpeed))
	}
	if opt.EncodeQP > 0 {
		m.setProp(st, "AVEncVideoEncodeQP", &winabi.CODECAPI_AVEncVideoEncodeQP, winabi.VT_UI8, uint64(opt.EncodeQP))
	}
	if opt.BufferMs > 0 {
		m.setProp(st, "AVEncCommonBufferSize", &winabi.CODECAPI_AVEncCommonBufferSize, winabi.VT_UI4, uint64(cfg.BitrateBps)*uint64(opt.BufferMs)/1000)
	}
	if opt.MinQP > 0 {
		m.setProp(st, "AVEncVideoMinQP", &winabi.CODECAPI_AVEncVideoMinQP, winabi.VT_UI4, uint64(opt.MinQP))
	}
	if opt.MaxQP > 0 {
		m.setProp(st, "AVEncVideoMaxQP", &winabi.CODECAPI_AVEncVideoMaxQP, winabi.VT_UI4, uint64(opt.MaxQP))
	}
	m.setProp(st, "AVLowLatencyMode=on", &winabi.CODECAPI_AVLowLatencyMode, winabi.VT_BOOL, winabi.VARIANT_TRUE)
	m.askSlices(cfg, opt, st)
	m.setProp(st, "AVEncMPVDefaultBPictureCount=0", &winabi.CODECAPI_AVEncMPVDefaultBPictureCount, winabi.VT_UI4, 0)
	// No periodic IDR: a "group of pictures" of an hour. Key frames come only
	// when asked for (RequestKeyFrame).
	m.setProp(st, "AVEncMPVGOPSize=1h", &winabi.CODECAPI_AVEncMPVGOPSize, winabi.VT_UI4, uint64(cfg.FPS)*3600)
	if cfg.RefreshPeriod > 0 && opt.IntraRefreshValue > 0 { // 0 = not asked: see Options
		ir := &st.IntraRefresh
		ir.Asked = true
		ir.Value = opt.IntraRefreshValue
		if m.codec != nil {
			// IsSupported answers S_OK for yes.
			mfDoing.Set("mf ICodecAPI IsSupported")
			ir.Supported = m.codec.Call(winabi.ICodecAPI_IsSupported, uintptr(unsafe.Pointer(&winabi.CODECAPI_AVEncVideoGradualIntraRefresh))) == winabi.S_OK
		}
		err := m.setProp(st, "AVEncVideoGradualIntraRefresh", &winabi.CODECAPI_AVEncVideoGradualIntraRefresh, winabi.VT_UI4, uint64(ir.Value))
		ir.Accepted = err == nil
		if n := len(st.Settings); n > 0 {
			ir.HRESULT = st.Settings[n-1].HRESULT
		}
	}

	mfDoing.Set("mf MFCreateMediaType")
	out, err := newMediaType()
	if err != nil {
		return err
	}
	defer winabi.Release(&out)
	if err := videoType(out, &winabi.MFVideoFormat_H264, cfg); err != nil {
		return fmt.Errorf("output type: %w", err)
	}
	if err := setU32(out, &winabi.MF_MT_AVG_BITRATE, uint32(cfg.BitrateBps)); err != nil {
		return fmt.Errorf("output type: %w", err)
	}
	// Baseline. Whether an encoder's "Base" stream also sets the constrained
	// flag browsers ask for in SDP is read from the SPS by the test tools, not here.
	setU32(out, &winabi.MF_MT_MPEG2_PROFILE, winabi.EAVEncH264VProfile_Base)
	mfDoing.Set("mf SetOutputType")
	if err := m.t.Do(winabi.IMFTransform_SetOutputType, 0, uintptr(unsafe.Pointer(out)), 0); err != nil {
		return fmt.Errorf("SetOutputType(H264 baseline %dx%d@%d): %w", cfg.W, cfg.H, cfg.FPS, err)
	}
	in, err := newMediaType()
	if err != nil {
		return err
	}
	defer winabi.Release(&in)
	if err := videoType(in, &winabi.MFVideoFormat_NV12, cfg); err != nil {
		return fmt.Errorf("input type: %w", err)
	}
	mfDoing.Set("mf SetInputType")
	if err := m.t.Do(winabi.IMFTransform_SetInputType, 0, uintptr(unsafe.Pointer(in)), 0); err != nil {
		return fmt.Errorf("SetInputType(NV12): %w", err)
	}

	var si winabi.MFT_OUTPUT_STREAM_INFO
	mfDoing.Set("mf GetOutputStreamInfo")
	if err := m.t.Do(winabi.IMFTransform_GetOutputStreamInfo, 0, uintptr(unsafe.Pointer(&si))); err != nil {
		return fmt.Errorf("GetOutputStreamInfo: %w", err)
	}
	m.mftAllocates = si.DwFlags&winabi.MFT_OUTPUT_STREAM_PROVIDES_SAMPLES != 0
	m.outSize = si.CbSize
	if min := uint32(cfg.W * cfg.H); m.outSize < min {
		m.outSize = min // room for a worst-case key frame when the transform names no size
	}
	if m.async {
		if m.events, err = m.t.QueryInterface(&winabi.IID_IMFMediaEventGenerator); err != nil {
			return fmt.Errorf("asynchronous transform without an event generator: %w", err)
		}
	}
	m.loadSeqHeader()
	mfDoing.Set("mf begin streaming")
	if err := m.t.Do(winabi.IMFTransform_ProcessMessage, winabi.MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0); err != nil {
		return fmt.Errorf("begin streaming: %w", err)
	}
	m.streaming = true
	mfDoing.Set("mf start of stream")
	if err := m.t.Do(winabi.IMFTransform_ProcessMessage, winabi.MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0); err != nil {
		return fmt.Errorf("start of stream: %w", err)
	}
	return nil
}

// askSlices: one slice per frame, see Options.Slices. Before the
// media types, with the other static properties: Microsoft's page of
// CODECAPI_AVEncSliceControlMode calls it "a static API", the page of
// CODECAPI_AVEncSliceControlSize calls slice control dynamic; set before
// streaming, both readings are satisfied. A refusal is recorded, not fatal.
func (m *mft) askSlices(cfg media.EncoderConfig, opt Options, st *Stats) {
	st.Slices.Asked, st.Slices.Rows, st.Slices.Threads = opt.Slices, 0, 0
	threads := opt.Threads
	if opt.Slices == "one" {
		rows := uint32((cfg.H + 15) / 16)
		st.Slices.Rows = rows
		m.setProp(st, "AVEncSliceControlMode=2", &winabi.CODECAPI_AVEncSliceControlMode, winabi.VT_UI4, 2)
		m.setProp(st, fmt.Sprintf("AVEncSliceControlSize=%d rows", rows), &winabi.CODECAPI_AVEncSliceControlSize, winabi.VT_UI4, uint64(rows))
		if !m.hw && threads == 0 {
			threads = 1
		}
	}
	if threads > 0 {
		st.Slices.Threads = threads
		m.setProp(st, fmt.Sprintf("AVEncNumWorkerThreads=%d", threads), &winabi.CODECAPI_AVEncNumWorkerThreads, winabi.VT_UI4, uint64(threads))
	}
}

// loadSeqHeader reads SPS+PPS from the current output type, if it has them yet.
func (m *mft) loadSeqHeader() {
	if len(m.seqHdr) > 0 || m.seqTries >= 10 {
		return
	}
	m.seqTries++
	var ty *winabi.Obj
	mfDoing.Set("mf GetOutputCurrentType")
	if m.t.Do(winabi.IMFTransform_GetOutputCurrentType, 0, uintptr(unsafe.Pointer(&ty))) != nil || ty == nil {
		return
	}
	defer winabi.Release(&ty)
	var p *byte
	var n uint32
	if ty.Do(winabi.IMFAttributes_GetAllocatedBlob, uintptr(unsafe.Pointer(&winabi.MF_MT_MPEG_SEQUENCE_HEADER)),
		uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&n))) != nil || p == nil {
		return
	}
	if n > 0 && n < 4096 {
		m.seqHdr = append([]byte(nil), unsafe.Slice(p, int(n))...)
	}
	procCoTaskMemFree.Call(uintptr(unsafe.Pointer(p)))
}

func newSample(size uint32) (*winabi.Obj, *winabi.Obj, error) {
	var buf, s *winabi.Obj
	r, _, _ := procMFCreateMemoryBuffer.Call(uintptr(size), uintptr(unsafe.Pointer(&buf)))
	if err := winabi.Check(r); err != nil {
		return nil, nil, fmt.Errorf("MFCreateMemoryBuffer(%d): %w", size, err)
	}
	r, _, _ = procMFCreateSample.Call(uintptr(unsafe.Pointer(&s)))
	if err := winabi.Check(r); err != nil {
		winabi.Release(&buf)
		return nil, nil, fmt.Errorf("MFCreateSample: %w", err)
	}
	if err := s.Do(winabi.IMFSample_AddBuffer, uintptr(unsafe.Pointer(buf))); err != nil {
		winabi.Release(&buf)
		winabi.Release(&s)
		return nil, nil, fmt.Errorf("AddBuffer: %w", err)
	}
	return s, buf, nil
}

// makeInput wraps one picture as an NV12 sample.
func makeInput(f *media.Frame, pts, dur int64) (*winabi.Obj, error) {
	n := media.NV12Size(f.W, f.H)
	s, buf, err := newSample(uint32(n))
	if err != nil {
		return nil, err
	}
	defer winabi.Release(&buf)
	var p *byte
	var max, cur uint32
	if err := buf.Do(winabi.IMFMediaBuffer_Lock, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&max)), uintptr(unsafe.Pointer(&cur))); err != nil || p == nil || int(max) < n {
		winabi.Release(&s)
		return nil, fmt.Errorf("locking the input buffer (%d of %d bytes): %v", max, n, err)
	}
	media.I420ToNV12(unsafe.Slice(p, n), f)
	buf.Call(winabi.IMFMediaBuffer_Unlock)
	if err := buf.Do(winabi.IMFMediaBuffer_SetCurrentLength, uintptr(n)); err != nil {
		winabi.Release(&s)
		return nil, err
	}
	s.Call(winabi.IMFSample_SetSampleTime, uintptr(pts))
	s.Call(winabi.IMFSample_SetSampleDuration, uintptr(dur))
	return s, nil
}

// readSample copies an output sample's bytes out and says whether the
// encoder marked it a clean point (a key frame).
func readSample(s *winabi.Obj) (data []byte, clean bool, qp int, err error) {
	var v uint32
	if s.Do(winabi.IMFAttributes_GetUINT32, uintptr(unsafe.Pointer(&winabi.MFSampleExtension_CleanPoint)), uintptr(unsafe.Pointer(&v))) == nil {
		clean = v != 0
	}
	qp = -1
	var q uint64
	if s.Do(winabi.IMFAttributes_GetUINT64, uintptr(unsafe.Pointer(&winabi.MFSampleExtension_VideoEncodeQP)), uintptr(unsafe.Pointer(&q))) == nil {
		qp = int(q & 0xffff)
	}
	var buf *winabi.Obj
	if err := s.Do(winabi.IMFSample_ConvertToContiguousBuffer, uintptr(unsafe.Pointer(&buf))); err != nil {
		return nil, false, qp, fmt.Errorf("ConvertToContiguousBuffer: %w", err)
	}
	defer winabi.Release(&buf)
	var p *byte
	var max, cur uint32
	if err := buf.Do(winabi.IMFMediaBuffer_Lock, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&max)), uintptr(unsafe.Pointer(&cur))); err != nil {
		return nil, false, qp, fmt.Errorf("locking the output buffer: %w", err)
	}
	if p != nil && cur > 0 {
		data = append([]byte(nil), unsafe.Slice(p, int(cur))...)
	}
	buf.Call(winabi.IMFMediaBuffer_Unlock)
	return data, clean, qp, nil
}

// renegotiate answers MF_E_TRANSFORM_STREAM_CHANGE: take the output type the
// transform now offers.
func (m *mft) renegotiate() error {
	var ty *winabi.Obj
	if err := m.t.Do(winabi.IMFTransform_GetOutputAvailableType, 0, 0, uintptr(unsafe.Pointer(&ty))); err != nil {
		return fmt.Errorf("stream change, no output type offered: %w", err)
	}
	defer winabi.Release(&ty)
	if err := m.t.Do(winabi.IMFTransform_SetOutputType, 0, uintptr(unsafe.Pointer(ty)), 0); err != nil {
		return fmt.Errorf("stream change, the offered type was refused: %w", err)
	}
	m.seqHdr, m.seqTries = nil, 0
	return nil
}

// pull calls ProcessOutput once (or, with retry, again after a stream change)
// and queues what came. got=false with a nil error = the transform wants input.
func (m *mft) pull(retry bool) (got bool, err error) {
	for tries := 0; ; tries++ {
		var ob winabi.MFT_OUTPUT_DATA_BUFFER
		if !m.mftAllocates {
			s, buf, err := newSample(m.outSize)
			if err != nil {
				return false, err
			}
			winabi.Release(&buf)
			ob.PSample = unsafe.Pointer(s)
		}
		var status uint32
		mfDoing.Set("mf ProcessOutput")
		r := m.t.Call(winabi.IMFTransform_ProcessOutput, 0, 1, uintptr(unsafe.Pointer(&ob)), uintptr(unsafe.Pointer(&status)))
		if ob.PEvents != nil {
			ev := (*winabi.Obj)(ob.PEvents)
			winabi.Release(&ev)
		}
		s := (*winabi.Obj)(ob.PSample) // ours, or the transform's; one reference either way
		if hrIs(r, winabi.MF_E_TRANSFORM_NEED_MORE_INPUT) {
			winabi.Release(&s)
			return false, nil
		}
		if hrIs(r, winabi.MF_E_TRANSFORM_STREAM_CHANGE) {
			winabi.Release(&s)
			if err := m.renegotiate(); err != nil {
				return false, err
			}
			if retry && tries < 2 {
				continue
			}
			return false, nil
		}
		if err := winabi.Check(r); err != nil {
			winabi.Release(&s)
			return false, fmt.Errorf("ProcessOutput: %w", err)
		}
		if s == nil {
			return false, errors.New("ProcessOutput succeeded and gave no sample")
		}
		data, clean, qp, err := readSample(s)
		winabi.Release(&s)
		if err != nil {
			return false, err
		}
		if len(data) == 0 {
			return false, nil
		}
		m.loadSeqHeader()
		u := normalize(data, m.seqHdr)
		u.qp = qp
		if u.unknown {
			u.key = clean // all we have to go by
		}
		m.out = append(m.out, u)
		m.outputs++
		return true, nil
	}
}

// pump takes every event that is waiting, without waiting itself.
func (m *mft) pump() error {
	for {
		var ev *winabi.Obj
		mfDoing.Set("mf GetEvent")
		r := m.events.Call(winabi.IMFMediaEventGenerator_GetEvent, winabi.MF_EVENT_FLAG_NO_WAIT, uintptr(unsafe.Pointer(&ev)))
		if hrIs(r, winabi.MF_E_NO_EVENTS_AVAILABLE) {
			return nil
		}
		if err := winabi.Check(r); err != nil {
			return fmt.Errorf("GetEvent: %w", err)
		}
		var typ, status uint32
		ev.Call(winabi.IMFMediaEvent_GetType, uintptr(unsafe.Pointer(&typ)))
		ev.Call(winabi.IMFMediaEvent_GetStatus, uintptr(unsafe.Pointer(&status)))
		winabi.Release(&ev)
		switch typ {
		case winabi.METransformNeedInput:
			m.needInput++
		case winabi.METransformHaveOutput:
			// Exactly one ProcessOutput per event.
			if _, err := m.pull(false); err != nil {
				return err
			}
		case winabi.MEError:
			return fmt.Errorf("the encoder reported an error event: %w", winabi.HRESULT(status))
		}
	}
}

// encode feeds one picture. took=false: the transform was not ready and the
// picture was dropped. Whatever came out is in m.out.
func (m *mft) encode(f *media.Frame, pts, dur int64) (took bool, err error) {
	if m.async {
		deadline := time.Now().Add(asyncNeedInputWait)
		for {
			if err := m.pump(); err != nil {
				return false, err
			}
			if m.needInput > 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if m.needInput == 0 {
			return false, nil
		}
	}
	s, err := makeInput(f, pts, dur)
	if err != nil {
		return false, err
	}
	mfDoing.Set("mf ProcessInput")
	r := m.t.Call(winabi.IMFTransform_ProcessInput, 0, uintptr(unsafe.Pointer(s)), 0)
	if !m.async && hrIs(r, winabi.MF_E_NOTACCEPTING) {
		// Full: take what it has, then offer the picture once more.
		for {
			got, err := m.pull(true)
			if err != nil {
				winabi.Release(&s)
				return false, err
			}
			if !got {
				break
			}
		}
		mfDoing.Set("mf ProcessInput")
		r = m.t.Call(winabi.IMFTransform_ProcessInput, 0, uintptr(unsafe.Pointer(s)), 0)
	}
	winabi.Release(&s)
	if hrIs(r, winabi.MF_E_NOTACCEPTING) {
		return false, nil
	}
	if err := winabi.Check(r); err != nil {
		return false, fmt.Errorf("ProcessInput: %w", err)
	}
	m.inputs++
	if !m.async {
		for {
			got, err := m.pull(true)
			if err != nil {
				return true, err
			}
			if !got {
				return true, nil
			}
		}
	}
	m.needInput--
	// Give the encoder most of one frame time to hand the picture back, so a
	// low-delay encoder adds no frame of delay; one that needs longer is
	// simply collected at the next call.
	wait := time.Duration(dur) * 100 * 3 / 4 // dur is in 100 ns units
	if wait > 25*time.Millisecond {
		wait = 25 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for len(m.out) == 0 {
		if err := m.pump(); err != nil {
			return true, err
		}
		if len(m.out) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return true, nil
}

// openTransform activates the first transform of the wanted kind that can be
// configured. Hardware candidates that fail are written into st.HardwareTried.
func openTransform(hw bool, cfg media.EncoderConfig, opt Options, st *Stats) (*mft, error) {
	flags := uintptr(winabi.MFT_ENUM_FLAG_SYNCMFT | winabi.MFT_ENUM_FLAG_SORTANDFILTER)
	if hw {
		flags = winabi.MFT_ENUM_FLAG_HARDWARE | winabi.MFT_ENUM_FLAG_SORTANDFILTER
	}
	// MFTEnumEx takes the category GUID by value; on x86_64 a 16-byte struct
	// "by value" is the address of the caller's copy.
	cat := winabi.MFT_CATEGORY_VIDEO_ENCODER
	in := winabi.MFT_REGISTER_TYPE_INFO{GuidMajorType: winabi.MFMediaType_Video, GuidSubtype: winabi.MFVideoFormat_NV12}
	out := winabi.MFT_REGISTER_TYPE_INFO{GuidMajorType: winabi.MFMediaType_Video, GuidSubtype: winabi.MFVideoFormat_H264}
	var list *[1024]*winabi.Obj
	var count uint32
	mfDoing.Set("mf MFTEnumEx")
	r, _, _ := procMFTEnumEx.Call(uintptr(unsafe.Pointer(&cat)), flags,
		uintptr(unsafe.Pointer(&in)), uintptr(unsafe.Pointer(&out)),
		uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&count)))
	if err := winabi.Check(r); err != nil {
		return nil, fmt.Errorf("MFTEnumEx: %w", err)
	}
	if list == nil || count == 0 {
		if hw {
			return nil, errors.New("this machine has no hardware H.264 encoder transform")
		}
		return nil, errors.New("this Windows has no software H.264 encoder transform (Server without Media Foundation, or an N edition)")
	}
	if count > uint32(len(list)) {
		count = uint32(len(list))
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(list)))
	var chosen *mft
	var last error
	for i := uint32(0); i < count; i++ {
		act := list[i]
		if chosen == nil {
			name := "(unnamed)"
			var ws *uint16
			var n uint32
			if act.Do(winabi.IMFAttributes_GetAllocatedString, uintptr(unsafe.Pointer(&winabi.MFT_FRIENDLY_NAME_Attribute)),
				uintptr(unsafe.Pointer(&ws)), uintptr(unsafe.Pointer(&n))) == nil && ws != nil {
				name = windows.UTF16PtrToString(ws)
				procCoTaskMemFree.Call(uintptr(unsafe.Pointer(ws)))
			}
			m := &mft{hw: hw, friendly: name, act: act}
			act = nil // m owns it now: close() shuts it down and releases it
			mfDoing.Set("mf ActivateObject " + name)
			err := m.act.Do(winabi.IMFActivate_ActivateObject, uintptr(unsafe.Pointer(&winabi.IID_IMFTransform)), uintptr(unsafe.Pointer(&m.t)))
			if err == nil {
				err = m.configure(cfg, opt, st)
			}
			if err == nil {
				chosen = m
			} else {
				last = fmt.Errorf("%s: %w", name, err)
				if hw {
					st.HardwareTried = append(st.HardwareTried, last.Error())
				}
				m.close(opt.Logf)
			}
		}
		winabi.Release(&act) // the candidates not activated
	}
	if chosen == nil {
		return nil, last
	}
	return chosen, nil
}

// ------------------------------------------------------------------ encoder

// Media Foundation's thread. Every Media Foundation call of the
// process is made on ONE OS thread that initialises COM (multithreaded) and
// starts Media Foundation once and NEVER undoes either. Before, each encoder
// had its own thread that called MFShutdown and CoUninitialize at the end of
// every session; CoUninitialize "unloads all DLLs loaded by the thread", and
// an asynchronous hardware transform still has threads of its own running
// after we let go of it. Keeping the platform up for the process costs one
// thread and Media Foundation's own work queues.
var mfPlatform struct {
	once  sync.Once
	calls chan func()
	err   error
}

func platform() (chan func(), error) {
	mfPlatform.once.Do(func() {
		mfDoing.Set("loading mfplat.dll")
		if err := mfplat.Load(); err != nil {
			mfPlatform.err = fmt.Errorf("Media Foundation is not on this Windows: %w", err)
			return
		}
		calls := make(chan func())
		ready := make(chan error)
		go func() {
			runtime.LockOSThread() // never unlocked: this thread is Media Foundation's for the life of the process
			comInit := false
			mfDoing.Set("CoInitializeEx")
			r, _, _ := procCoInitializeEx.Call(0, winabi.COINIT_MULTITHREADED)
			if winabi.Check(r) == nil {
				comInit = true
			} else if !hrIs(r, winabi.RPC_E_CHANGED_MODE) {
				ready <- fmt.Errorf("CoInitializeEx: %w", winabi.Check(r))
				return
			}
			mfDoing.Set("mf MFStartup")
			r, _, _ = procMFStartup.Call(winabi.MF_VERSION, winabi.MFSTARTUP_FULL)
			if err := winabi.Check(r); err != nil {
				if comInit {
					procCoUninitialize.Call()
				}
				ready <- fmt.Errorf("MFStartup: %w", err)
				return
			}
			ready <- nil
			for f := range calls { // never closed
				f()
			}
		}()
		if err := <-ready; err != nil {
			mfPlatform.err = err
			return
		}
		mfPlatform.calls = calls
	})
	return mfPlatform.calls, mfPlatform.err
}

// Encoder implements media.Encoder. Every Media Foundation call is made on
// the process's Media Foundation thread (platform above).
type Encoder struct {
	cfg   media.EncoderConfig
	opt   Options
	calls chan func()

	// worker thread only
	m        *mft
	st       Stats
	frameNo  int64
	captured []time.Time // capture times of the pictures inside the encoder

	// any goroutine
	pendingBitrate atomic.Int64
	curBps         int64 // worker thread: the bitrate the session asked for last
	keyLow         bool  // worker thread: the last frame was a low-rate key frame
	wantKey        atomic.Bool
	frameQP        atomic.Int32 // QP for AVEncVideoEncodeFrameTypeQP, 0 = leave
	// CutGuard state, worker thread only
	prevLuma []byte
	blockSum []int32
	floorNow int     // MinQP currently set by the guard (0 = the configured MinQP)
	guardK   float64 // size model constant
	floorFor []int   // the floor each picture inside the encoder was given (FIFO like captured)
	bpsFor   []int64 // and the bitrate it was made at
	rc       *ownRC
	rcPlans  []rcFrame // FIFO like captured
	rcSet    int       // the EncodeQP last set
	prevCapt time.Time
	same     unchanged // worker thread: pictures that say "nothing changed"
	set      settling  // worker thread: is the last picture as fine as it gets
	mu       sync.Mutex
	pub      Stats
	closed   bool
	dyn      []dynProp // under mu
}

var _ media.Encoder = (*Encoder)(nil)

// New opens the encoder: a hardware transform if the machine has one that
// accepts the settings (unless opt.SoftwareOnly), else Microsoft's software one.
func New(cfg media.EncoderConfig, opt Options) (*Encoder, error) {
	if cfg.W <= 0 || cfg.H <= 0 || cfg.W%2 != 0 || cfg.H%2 != 0 || cfg.FPS <= 0 || cfg.BitrateBps <= 0 {
		return nil, fmt.Errorf("mfh264: bad config %+v (even size, frame rate and bitrate are needed)", cfg)
	}
	calls, err := platform()
	if err != nil {
		return nil, err
	}
	// a log that blocks is not a driver that hangs: the teardown's lines have their own word, which the
	// watchdog does not judge (every line is written on Media Foundation's thread)
	opt.Logf = mfDoing.Log(opt.Logf)
	e := &Encoder{cfg: cfg, opt: opt, calls: calls, curBps: int64(cfg.BitrateBps)}
	if opt.OwnRC {
		e.rc = newOwnRC(opt.CutCapMs, opt.CutMAD)
		if opt.RCRiskPct > 0 {
			e.rc.riskShare = float64(opt.RCRiskPct) / 100
		}
		if opt.RCStartPct > 0 {
			e.rc.startShare = float64(opt.RCStartPct) / 100
		}
		e.opt.RateMode, e.opt.CutGuard = "quality", false
		e.opt.EncodeQP = uint32(e.rc.startQP(int64(cfg.BitrateBps)))
		e.rcSet = int(e.opt.EncodeQP)
	}
	e.do(func() { err = e.open(!opt.SoftwareOnly) })
	if err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

func (e *Encoder) do(f func()) {
	done := make(chan struct{})
	e.calls <- func() {
		defer close(done)
		f()
		e.mu.Lock()
		e.pub = e.st
		e.pub.HardwareTried = append([]string(nil), e.st.HardwareTried...)
		e.pub.Settings = append([]Setting(nil), e.st.Settings...)
		e.mu.Unlock()
	}
	<-done
}

// open (worker thread) makes e.m: hardware first when asked, then software.
func (e *Encoder) open(tryHardware bool) error {
	if tryHardware {
		if m, err := openTransform(true, e.cfg, e.opt, &e.st); err == nil {
			e.adopt(m)
			return nil
		} else if len(e.st.HardwareTried) == 0 {
			e.st.HardwareTried = append(e.st.HardwareTried, err.Error())
		}
	}
	m, err := openTransform(false, e.cfg, e.opt, &e.st)
	if err != nil {
		return err
	}
	e.adopt(m)
	return nil
}

func (e *Encoder) adopt(m *mft) {
	e.m, e.same, e.set = m, unchanged{}, settling{}
	e.captured = e.captured[:0]
	e.floorFor, e.bpsFor, e.rcPlans = e.floorFor[:0], e.bpsFor[:0], e.rcPlans[:0]
	e.st.Name = "mf-h264-sw"
	if m.hw {
		e.st.Name = "mf-h264-hw"
	}
	e.st.FriendlyName, e.st.Async = m.friendly, m.async
}

// toSoftware (worker thread): the hardware encoder failed after it had started.
func (e *Encoder) toSoftware(why string) error {
	e.st.FellBackMidStream++
	e.st.HardwareTried = append(e.st.HardwareTried, e.m.friendly+", mid-stream: "+why)
	e.st.LastError = why
	e.st.LastTeardown = e.m.close(e.opt.Logf).String()
	e.m = nil
	return e.open(false) // a new encoder starts with a key frame by itself
}

func (e *Encoder) Codec() media.Codec { return media.H264 }

func (e *Encoder) Name() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pub.Name
}

// Stats returns the counters as they stood after the last Encode.
func (e *Encoder) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pub
}

// IntraRefreshAccepted: the encoder in use took the intra-refresh property
// without an error. It does not prove the encoder then refreshes.
func (e *Encoder) IntraRefreshAccepted() bool { return e.Stats().IntraRefresh.Accepted }

func (e *Encoder) SetBitrate(bps int) {
	if bps > 0 {
		e.pendingBitrate.Store(int64(bps))
	}
}

func (e *Encoder) RequestKeyFrame() { e.wantKey.Store(true) }

// dynProps: properties to set before the next frame (for probing which ones
// are read mid-stream). Key: "quality" (AVEncCommonQuality), "encode_qp"
// (AVEncVideoEncodeQP), "min_qp", "max_qp".
type dynProp struct {
	name string
	v    uint64
}

// SetDynamic queues one property for the next frame.
func (e *Encoder) SetDynamic(name string, v uint64) {
	e.mu.Lock()
	e.dyn = append(e.dyn, dynProp{name, v})
	e.mu.Unlock()
}

// SetFrameQP asks for this QP (I and P) from the next frame on, through
// AVEncVideoEncodeFrameTypeQP (only with Options.FrameQP). 0 = leave it.
func (e *Encoder) SetFrameQP(qp int) { e.frameQP.Store(int32(qp)) }

var errClosed = errors.New("mfh264: closed")

func (e *Encoder) Encode(f *media.Frame) (out *media.EncodedFrame, err error) {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	if f.W != e.cfg.W || f.H != e.cfg.H {
		return nil, fmt.Errorf("mfh264: picture is %dx%d, the encoder was opened for %dx%d", f.W, f.H, e.cfg.W, e.cfg.H)
	}
	e.do(func() { out, err = e.encode(f) })
	return out, err
}

func (e *Encoder) encode(f *media.Frame) (*media.EncodedFrame, error) {
	if e.m == nil {
		return nil, errClosed
	}
	if b := e.pendingBitrate.Swap(0); b > 0 {
		e.curBps = b
		if !e.keyLow { // a low-rate key frame is being made: its own rate stands for this frame
			e.setRate(b, "running")
		}
	}
	if e.keyLow { // the frame after a low-rate key frame: put the rate back
		e.keyLow = false
		e.setRate(e.curBps, "after key")
	}
	keyAsked := e.frameNo == 0
	if e.wantKey.Swap(false) {
		keyAsked = true
		if k := e.opt.KeyAtKbps; k > 0 {
			e.setRate(int64(k)*1000, "key frame")
			e.keyLow = true
		}
		if err := e.m.setProp(&e.st, "AVEncVideoForceKeyFrame", &winabi.CODECAPI_AVEncVideoForceKeyFrame, winabi.VT_UI4, 1); err != nil {
			e.st.LastError = "key frame request refused: " + err.Error()
		}
		e.trimSettings()
	}
	e.mu.Lock()
	dyn := e.dyn
	e.dyn = nil
	e.mu.Unlock()
	for _, d := range dyn {
		ids := map[string]*winabi.GUID{"quality": &winabi.CODECAPI_AVEncCommonQuality, "encode_qp": &winabi.CODECAPI_AVEncVideoEncodeQP,
			"min_qp": &winabi.CODECAPI_AVEncVideoMinQP, "max_qp": &winabi.CODECAPI_AVEncVideoMaxQP}
		vt := uint16(winabi.VT_UI4)
		if d.name == "encode_qp" {
			vt = winabi.VT_UI8
		}
		if id := ids[d.name]; id != nil {
			if err := e.m.setProp(&e.st, d.name+" (dynamic)", id, vt, d.v); err != nil {
				e.st.DynErr++
			} else {
				e.st.DynSet++
			}
			e.trimSettings()
		}
	}
	var plan rcFrame
	if e.rc != nil {
		mad, changed, fresh := e.lumaChange(f)
		e.st.LastMAD, e.st.LastChanged = mad, changed
		dt := 0.0
		if !e.prevCapt.IsZero() && !f.Captured.IsZero() {
			dt = f.Captured.Sub(e.prevCapt).Seconds()
		}
		e.prevCapt = f.Captured
		plan = e.rc.plan(mad, changed, dt, keyAsked || fresh, e.curBps)
		if plan.cut {
			e.st.RCCuts++
		}
		e.st.RCQP, e.st.RCTarget = plan.qp, int(plan.target)
		if plan.qp != e.rcSet {
			if err := e.m.setProp(&e.st, "AVEncVideoEncodeQP (rc)", &winabi.CODECAPI_AVEncVideoEncodeQP, winabi.VT_UI8, uint64(plan.qp)); err != nil {
				e.st.RCErr++
				e.st.LastError = "rc: EncodeQP refused: " + err.Error()
			} else {
				e.rcSet = plan.qp
			}
			e.trimSettings()
		}
	}
	floor := 0
	if e.opt.CutGuard {
		floor = e.guard(f, keyAsked)
	}
	if e.opt.FrameQP {
		if q := uint64(e.frameQP.Load()); q > 0 {
			v := winabi.VARIANT{Vt: winabi.VT_UI8, Val: q | q<<16 | q<<32}
			r := e.m.codec.Call(winabi.ICodecAPI_SetValue, uintptr(unsafe.Pointer(&winabi.CODECAPI_AVEncVideoEncodeFrameTypeQP)), uintptr(unsafe.Pointer(&v)))
			if winabi.Check(r) == nil {
				e.st.FrameQPSet++
			} else {
				e.st.FrameQPErr++
				e.st.LastError = fmt.Sprintf("AVEncVideoEncodeFrameTypeQP refused: 0x%08x", uint32(r))
			}
		}
	}
	dur := int64(10_000_000 / e.cfg.FPS)
	pts := e.frameNo * dur
	e.frameNo++

	took, err := e.m.encode(f, pts, dur)
	if e.m.hw && (err != nil || (e.m.outputs == 0 && e.m.inputs >= hwSilentInputs)) {
		why := "took pictures and gave nothing back"
		if err != nil {
			why = err.Error()
		}
		if err := e.toSoftware(why); err != nil {
			return nil, err
		}
		took, err = e.m.encode(f, pts, dur)
	}
	if err != nil {
		e.st.LastError = err.Error()
		return nil, err
	}
	if took {
		e.st.FramesIn++
		e.captured = append(e.captured, f.Captured)
		e.floorFor = append(e.floorFor, floor)
		if e.rc != nil {
			e.rcPlans = append(e.rcPlans, plan)
		}
		e.bpsFor = append(e.bpsFor, e.curBps)
	} else {
		e.st.Dropped++
	}
	if len(e.m.out) == 0 {
		return nil, nil
	}
	u := e.m.out[0]
	e.m.out = e.m.out[1:]
	when := f.Captured
	if len(e.captured) > 0 {
		when = e.captured[0]
		e.captured = e.captured[1:]
	}
	if !e.m.hw {
		var broken bool
		if u.data, broken = e.same.fix(u.data); broken {
			e.wantKey.Store(true)
		}
		e.st.UnchangedNot = e.same.why
	}
	e.st.FramesOut++
	e.st.LastQP = u.qp
	sl := &e.st.Slices
	sl.Last = u.slices
	if u.slices > sl.Max {
		sl.Max = u.slices
	}
	if u.slices == 1 {
		sl.One++
	} else if u.slices > 1 {
		sl.Many++
	}
	sl.NonSlice += uint64(u.nals - u.slices)
	fl, bps := 0, e.curBps
	if len(e.floorFor) > 0 {
		fl, bps = e.floorFor[0], e.bpsFor[0]
		e.floorFor, e.bpsFor = e.floorFor[1:], e.bpsFor[1:]
	}
	e.st.LastFloor = fl
	if len(u.data) > e.st.MaxBytes {
		e.st.MaxBytes = len(u.data)
	}
	if e.rc != nil && len(e.rcPlans) > 0 {
		e.rc.done(e.rcPlans[0], len(u.data), u.qp)
		e.rcPlans = e.rcPlans[1:]
	}
	if e.opt.CutGuard || e.rc != nil {
		if len(u.data) > e.capBytes(bps) {
			e.st.OverCap++
		}
		if fl > 0 && u.qp > 0 {
			// learn K from a guarded frame: the largest seen (errs toward a higher QP)
			if k := float64(len(u.data)) * math.Exp2(float64(u.qp)/6); k > e.guardK {
				e.guardK = k
				e.st.GuardK = k
			}
		}
	}
	if u.converted {
		e.st.ConvertedToAnnexB++
	}
	if u.headerAdded {
		e.st.HeadersAdded++
	}
	if u.unknown {
		e.st.UnknownFormat++
	}
	if u.key {
		e.st.KeyFrames++
		e.st.LastKeyBytes = len(u.data)
		if len(u.data) > e.st.MaxKeyBytes {
			e.st.MaxKeyBytes = len(u.data)
		}
		if e.cfg.KeyMaxBytes > 0 && len(u.data) > e.cfg.KeyMaxBytes {
			e.st.OverKeyMax++
		}
	}
	return &media.EncodedFrame{Codec: media.H264, Data: u.data, Key: u.key, Settled: e.set.made(e.rc, u.qp, bps, f.Same && !u.key, f.Captured), Captured: when}, nil
}

// Unchanged: a picture that says "nothing changed", made without the encoder (unchanged.go). nil: it cannot be
// said (a key frame is due, a hardware encoder, a stream of another kind): the caller encodes its picture again.
func (e *Encoder) Unchanged(at time.Time) (f *media.EncodedFrame) {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return nil
	}
	e.do(func() {
		if e.m == nil || e.m.hw || e.m.async || e.wantKey.Load() || len(e.m.out) > 0 || len(e.captured) > 0 {
			return
		}
		bps := e.curBps
		if p := e.pendingBitrate.Load(); p > 0 {
			bps = p
		}
		if !e.set.settled(e.rc, bps) {
			return
		}
		if e.set.touchUp(at) {
			e.st.TouchUps++
			return
		}
		if b := e.same.picture(); b != nil {
			e.st.Unchanged++
			f = &media.EncodedFrame{Codec: media.H264, Data: b, Settled: true, Captured: at}
		}
	})
	return f
}

func (e *Encoder) capBytes(bps int64) int {
	ms := e.opt.CutCapMs
	if ms <= 0 {
		ms = 100
	}
	return int(bps * int64(ms) / 8000)
}

// guard (worker thread) decides this picture's MinQP and sets it when it
// changes. Returns the floor given (0 = none).
func (e *Encoder) guard(f *media.Frame, keyAsked bool) int {
	mad, fresh := e.lumaMAD(f)
	if fresh {
		keyAsked = true
	}
	e.st.LastMAD = mad
	return e.guardFloor(mad, keyAsked)
}

// lumaMAD: mean absolute luma difference to the previous picture (every 4th
// pixel of every 4th row). fresh = there was no previous picture of this size.
func (e *Encoder) lumaMAD(f *media.Frame) (mad float64, fresh bool) {
	mad, _, fresh = e.lumaChange(f)
	return mad, fresh
}

// lumaChange: the mean absolute luma difference to the previous picture
// (every 4th pixel of every 4th row) and the share of 16x16 blocks whose own
// mean difference is over 6 (a change confined to part of the screen is
// diluted in the mean: a test saw 120-200 kB frames at a mean of 1.2-1.8).
func (e *Encoder) lumaChange(f *media.Frame) (mad, changed float64, fresh bool) {
	const step = 4
	sw, sh := (f.W+step-1)/step, (f.H+step-1)/step
	if len(e.prevLuma) != sw*sh {
		e.prevLuma = make([]byte, sw*sh)
		fresh = true
	}
	bw, bh := (sw+3)/4, (sh+3)/4
	if len(e.blockSum) != bw*bh {
		e.blockSum = make([]int32, bw*bh)
	}
	for i := range e.blockSum {
		e.blockSum[i] = 0
	}
	var sum int64
	for sy := 0; sy < sh; sy++ {
		row := f.Y[sy*step*f.StrideY:]
		prev := e.prevLuma[sy*sw : (sy+1)*sw]
		brow := e.blockSum[(sy/4)*bw:]
		for sx := 0; sx < sw; sx++ {
			v := row[sx*step]
			d := int32(v) - int32(prev[sx])
			if d < 0 {
				d = -d
			}
			sum += int64(d)
			brow[sx/4] += d
			prev[sx] = v
		}
	}
	n := 0
	for _, b := range e.blockSum {
		if b > 6*16 {
			n++
		}
	}
	return float64(sum) / float64(sw*sh), float64(n) / float64(len(e.blockSum)), fresh
}

func (e *Encoder) guardFloor(mad float64, keyAsked bool) int {
	thr := e.opt.CutMAD
	if thr <= 0 {
		thr = 10
	}
	want := 0
	if keyAsked || mad > thr {
		if e.guardK == 0 {
			e.guardK = 40000 * 64 // ~40 kB at QP 36 for a 1080p cut (measured); learnt from then on
			e.st.GuardK = e.guardK
		}
		q := int(math.Ceil(6 * math.Log2(e.guardK/float64(e.capBytes(e.curBps)))))
		if q < int(e.opt.MinQP) {
			q = int(e.opt.MinQP)
		}
		if q > 51 {
			q = 51
		}
		if q > 0 {
			want = q
			e.st.Guarded++
		}
	}
	if want != e.floorNow {
		v := uint64(want)
		if want == 0 {
			v = uint64(e.opt.MinQP)
		}
		if err := e.m.setProp(&e.st, "AVEncVideoMinQP (guard)", &winabi.CODECAPI_AVEncVideoMinQP, winabi.VT_UI4, v); err != nil {
			e.st.GuardErr++
			e.st.LastError = "guard: MinQP refused: " + err.Error()
		} else {
			e.floorNow = want
		}
		e.trimSettings()
	}
	return want
}

// setRate sets the mean bitrate (and with BufferMs the buffer) while running.
func (e *Encoder) setRate(b int64, why string) {
	if err := e.m.setProp(&e.st, "AVEncCommonMeanBitRate ("+why+")", &winabi.CODECAPI_AVEncCommonMeanBitRate, winabi.VT_UI4, uint64(b)); err != nil {
		e.st.LastError = "bitrate change refused: " + err.Error()
	}
	if e.opt.MaxRatePct > 0 {
		e.m.setProp(&e.st, "AVEncCommonMaxBitRate ("+why+")", &winabi.CODECAPI_AVEncCommonMaxBitRate, winabi.VT_UI4, uint64(b)*uint64(e.opt.MaxRatePct)/100)
	}
	if e.opt.BufferMs > 0 {
		e.m.setProp(&e.st, "AVEncCommonBufferSize ("+why+")", &winabi.CODECAPI_AVEncCommonBufferSize, winabi.VT_UI4, uint64(b)*uint64(e.opt.BufferMs)/1000)
	}
	e.trimSettings()
}

// trimSettings keeps the settings list from growing with every bitrate change.
func (e *Encoder) trimSettings() {
	const keep = 32
	if n := len(e.st.Settings); n > keep {
		e.st.Settings = append(e.st.Settings[:keep/2], e.st.Settings[n-keep/2:]...)
	}
}

func (e *Encoder) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.mu.Unlock()
	// Encode and Close both run on the platform thread one after the other,
	// so no picture is being fed while this runs (step 1 of teardown.go).
	e.do(func() {
		if e.m != nil {
			e.st.LastTeardown = e.m.close(e.opt.Logf).String()
			e.m = nil
		}
	})
	return nil
}
