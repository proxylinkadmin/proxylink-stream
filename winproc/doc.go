// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package winproc is the one way this program starts a process on Windows:
// created suspended, given ONLY the
// handles in an explicit list, put in a job object before its first
// instruction, then resumed. The service uses it for the worker, the notice
// and the clipboard helper; the worker for the encoder host. There is no
// second way (no os/exec for a child of ours on Windows).
package winproc
