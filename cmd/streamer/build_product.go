// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package main

// supportBuild: this program is a managed PC's streamer. The other one is made with -tags "support
// input" (support.go) and has none of the verbs that install or run a managed PC's service.
const supportBuild = false

func supportMain(string, []string) {}
