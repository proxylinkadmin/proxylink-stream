// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winabi

// Numeric constants. The generated C file asserts (unsigned int)(NAME) == value,
// or the expression after "//c:" when the Go name is not the C name.
// Only literal integers here (the generator parses this file).
const (
	// HRESULTs.
	S_OK                               = 0
	S_FALSE                            = 1
	E_ACCESSDENIED                     = 0x80070005
	E_NOTIMPL                          = 0x80004001
	E_INVALIDARG                       = 0x80070057
	DXGI_ERROR_INVALID_CALL            = 0x887A0001
	DXGI_ERROR_NOT_FOUND               = 0x887A0002
	DXGI_ERROR_UNSUPPORTED             = 0x887A0004
	DXGI_ERROR_DEVICE_REMOVED          = 0x887A0005
	DXGI_ERROR_NOT_CURRENTLY_AVAILABLE = 0x887A0022
	DXGI_ERROR_ACCESS_LOST             = 0x887A0026
	DXGI_ERROR_WAIT_TIMEOUT            = 0x887A0027
	DXGI_ERROR_SESSION_DISCONNECTED    = 0x887A0028
	MF_E_NOTACCEPTING                  = 0xC00D36B5
	MF_E_NO_EVENTS_AVAILABLE           = 0xC00D3E80
	MF_E_TRANSFORM_STREAM_CHANGE       = 0xC00D6D61
	MF_E_TRANSFORM_NEED_MORE_INPUT     = 0xC00D6D72
	MF_E_SHUTDOWN                      = 0xC00D3E85

	// Direct3D 11 / DXGI.
	D3D_DRIVER_TYPE_UNKNOWN     = 0
	D3D11_SDK_VERSION           = 7
	D3D11_BIND_SHADER_RESOURCE  = 0x8
	D3D11_USAGE_STAGING         = 3
	D3D11_CPU_ACCESS_READ       = 0x20000
	D3D11_MAP_READ              = 1
	DXGI_FORMAT_B8G8R8A8_UNORM  = 87
	DXGI_MODE_ROTATION_IDENTITY = 1

	// Exceptions and modules (crash line of the worker).
	EXCEPTION_ACCESS_VIOLATION                   = 0xC0000005
	EXCEPTION_CONTINUE_SEARCH                    = 0
	GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS       = 4
	GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 2

	// Desktops and GDI.
	UOI_NAME       = 2
	GENERIC_ALL    = 0x10000000
	SM_CXSCREEN    = 0
	SM_CYSCREEN    = 1
	SRCCOPY        = 0x00CC0020
	CAPTUREBLT     = 0x40000000
	BI_RGB         = 0
	DIB_RGB_COLORS = 0

	// Focused element (keyprobe).
	GWL_STYLE            = 0xFFFFFFF0
	ES_PASSWORD          = 0x20
	CLSCTX_INPROC_SERVER = 1

	// The shell's file operation.
	E_ABORT                        = 0x80004004
	E_NOINTERFACE                  = 0x80004002
	E_POINTER                      = 0x80004003
	FOF_SILENT                     = 0x4
	FOF_NOCONFIRMATION             = 0x10
	FOF_ALLOWUNDO                  = 0x40
	FOF_NOCONFIRMMKDIR             = 0x200
	FOF_NOERRORUI                  = 0x400
	FOF_NO_CONNECTED_ELEMENTS      = 0x2000
	FOF_WANTNUKEWARNING            = 0x4000
	FOFX_RECYCLEONDELETE           = 0x00080000
	FOFX_EARLYFAILURE              = 0x00100000
	TSF_DELETE_RECYCLE_IF_POSSIBLE = 0x80
	SIGDN_NORMALDISPLAY            = 0
	SIGDN_DESKTOPABSOLUTEPARSING   = 0x80028000
	SIGDN_FILESYSPATH              = 0x80058000
	COINIT_APARTMENTTHREADED       = 2
	COINIT_DISABLE_OLE1DDE         = 4

	// File ids and rename by handle.
	FILE_ID_TYPE_64        = 0  //c: FileIdType
	FILE_ID_TYPE_128       = 2  //c: ExtendedFileIdType
	FILE_ID_INFO_CLASS     = 18 //c: FileIdInfo
	FILE_RENAME_INFO_CLASS = 3  //c: FileRenameInfo
	FSCTL_SET_SPARSE       = 0x000900C4

	// COM.
	COINIT_MULTITHREADED = 0
	RPC_E_CHANGED_MODE   = 0x80010106
	VT_BOOL              = 11
	VT_UI4               = 19
	VT_UI8               = 21
	VARIANT_TRUE         = 0xFFFF //c: (unsigned short)VARIANT_TRUE

	// Media Foundation.
	MF_VERSION                                     = 0x00020070
	MFSTARTUP_FULL                                 = 0
	MFT_ENUM_FLAG_SYNCMFT                          = 0x01
	MFT_ENUM_FLAG_ASYNCMFT                         = 0x02
	MFT_ENUM_FLAG_HARDWARE                         = 0x04
	MFT_ENUM_FLAG_SORTANDFILTER                    = 0x40
	MFT_MESSAGE_COMMAND_FLUSH                      = 0
	MFT_MESSAGE_COMMAND_DRAIN                      = 1
	MFT_MESSAGE_NOTIFY_BEGIN_STREAMING             = 0x10000000
	MFT_MESSAGE_NOTIFY_END_STREAMING               = 0x10000001
	MFT_MESSAGE_NOTIFY_END_OF_STREAM               = 0x10000002
	MFT_MESSAGE_NOTIFY_START_OF_STREAM             = 0x10000003
	MFT_OUTPUT_STREAM_PROVIDES_SAMPLES             = 0x100
	MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES          = 0x200
	MF_EVENT_FLAG_NO_WAIT                          = 1
	MEError                                        = 1
	METransformNeedInput                           = 601
	METransformHaveOutput                          = 602
	METransformDrainComplete                       = 603
	MFVideoInterlace_Progressive                   = 2
	EAVEncCommonRateControlMode_CBR                = 0   //c: eAVEncCommonRateControlMode_CBR
	EAVEncCommonRateControlMode_LowDelayVBR        = 4   //c: eAVEncCommonRateControlMode_LowDelayVBR
	EAVEncCommonRateControlMode_PeakConstrainedVBR = 1   //c: eAVEncCommonRateControlMode_PeakConstrainedVBR
	EAVEncCommonRateControlMode_UnconstrainedVBR   = 2   //c: eAVEncCommonRateControlMode_UnconstrainedVBR
	EAVEncCommonRateControlMode_Quality            = 3   //c: eAVEncCommonRateControlMode_Quality
	EAVEncH264VProfile_Base                        = 66  //c: eAVEncH264VProfile_Base
	EAVEncH264VProfile_ConstrainedBase             = 256 //c: eAVEncH264VProfile_ConstrainedBase
)
