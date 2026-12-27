// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package awake

type none struct{}

func system() display { return none{} }

func (none) state() State            { return Unknown }
func (none) wake() error             { return nil }
func (none) keepOn() (func(), error) { return func() {}, nil }
