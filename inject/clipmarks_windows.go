// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows && input

package inject

// clipMarks: Windows is told not to keep what we put in the clipboard's history (Win+V) and not to send it to the
// person's other devices: emptying the clipboard at the end of a session empties neither. The first format alone says
// both, to Windows and to programs that watch the clipboard; the other two say each by its own name, as a DWORD of 0.
// https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats
var clipMarks = []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"}
