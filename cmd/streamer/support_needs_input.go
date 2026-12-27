// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support && !input

package main

// A support build without input could show the screen and control nothing. It is made with
// -tags "support input" only; this line stops any other try.
var _ = a_support_build_needs_the_input_tag_too
