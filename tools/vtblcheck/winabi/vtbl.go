// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winabi

// COM vtable slot numbers. Name = <interface>_<method>; the generated C file
// asserts offsetof(<interface>Vtbl, <method>)/sizeof(void*) == value.
// Only literal integers here (the generator parses this file).
const (
	IUnknown_QueryInterface = 0
	IUnknown_AddRef         = 1
	IUnknown_Release        = 2

	// UI Automation (keyprobe: is the focused element a password field).
	IUIAutomation_GetFocusedElement            = 8
	IUIAutomation2_put_ConnectionTimeout       = 61
	IUIAutomation2_put_TransactionTimeout      = 63
	IUIAutomationElement_get_CurrentIsPassword = 35

	// The shell's file operation. The IFileOperationProgressSink
	// slots are a table WE fill: a wrong number there is Windows calling the
	// wrong function of ours.
	IShellItem_BindToHandler                  = 3
	IShellItem_GetDisplayName                 = 5
	IEnumShellItems_Next                      = 3
	IFileOperation_Advise                     = 3
	IFileOperation_Unadvise                   = 4
	IFileOperation_SetOperationFlags          = 5
	IFileOperation_DeleteItem                 = 18
	IFileOperation_PerformOperations          = 21
	IFileOperation_GetAnyOperationsAborted    = 22
	IFileOperationProgressSink_PreDeleteItem  = 11
	IFileOperationProgressSink_PostDeleteItem = 12
	IFileOperationProgressSink_ResumeTimer    = 18

	IDXGIFactory1_EnumAdapters1  = 12
	IDXGIAdapter_EnumOutputs     = 7
	IDXGIAdapter_GetDesc         = 8
	IDXGIOutput_GetDesc          = 7
	IDXGIOutput1_DuplicateOutput = 22

	IDXGIOutputDuplication_GetDesc             = 7
	IDXGIOutputDuplication_AcquireNextFrame    = 8
	IDXGIOutputDuplication_GetFrameDirtyRects  = 9
	IDXGIOutputDuplication_GetFrameMoveRects   = 10
	IDXGIOutputDuplication_MapDesktopSurface   = 12
	IDXGIOutputDuplication_UnMapDesktopSurface = 13
	IDXGIOutputDuplication_ReleaseFrame        = 14

	ID3D11Device_CreateTexture2D              = 5
	ID3D11Texture2D_GetDesc                   = 10
	ID3D11DeviceContext_Map                   = 14
	ID3D11DeviceContext_Unmap                 = 15
	ID3D11DeviceContext_CopySubresourceRegion = 46
	ID3D11DeviceContext_CopyResource          = 47

	IMFAttributes_GetUINT32          = 7
	IMFAttributes_GetUINT64          = 8
	IMFAttributes_GetAllocatedString = 13
	IMFAttributes_GetAllocatedBlob   = 16
	IMFAttributes_SetUINT32          = 21
	IMFAttributes_SetUINT64          = 22
	IMFAttributes_SetGUID            = 24

	IMFActivate_ActivateObject = 33
	IMFActivate_ShutdownObject = 34

	IMFTransform_GetOutputStreamInfo    = 7
	IMFTransform_GetAttributes          = 8
	IMFTransform_GetOutputAvailableType = 14
	IMFTransform_SetInputType           = 15
	IMFTransform_SetOutputType          = 16
	IMFTransform_GetOutputCurrentType   = 18
	IMFTransform_ProcessMessage         = 23
	IMFTransform_ProcessInput           = 24
	IMFTransform_ProcessOutput          = 25

	IMFSample_SetSampleTime             = 36
	IMFSample_SetSampleDuration         = 38
	IMFSample_ConvertToContiguousBuffer = 41
	IMFSample_AddBuffer                 = 42
	IMFSample_GetTotalLength            = 45

	IMFMediaBuffer_Lock             = 3
	IMFMediaBuffer_Unlock           = 4
	IMFMediaBuffer_SetCurrentLength = 6

	IMFMediaEventGenerator_GetEvent = 3

	IMFShutdown_Shutdown          = 3
	IMFShutdown_GetShutdownStatus = 4
	IMFMediaEvent_GetType         = 33
	IMFMediaEvent_GetStatus       = 35

	ICodecAPI_IsSupported = 3
	ICodecAPI_GetValue    = 8
	ICodecAPI_SetValue    = 9
)
