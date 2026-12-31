// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

// slowFS (customer_rules_test.go) hides everything but FS. support_test.go has the other program's half.
func (s *slowFS) RunPlaces() (RunPlaces, error) { return s.FS.(runPlaceFS).RunPlaces() }
