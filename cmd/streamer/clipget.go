// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"

	"github.com/proxylinkadmin/proxylink-stream/inject"
	"github.com/proxylinkadmin/proxylink-stream/svcpipe"
)

// clipGet: the clipboard helper's get. A text over the limit is said to be.
func clipGet() ([]uint16, uint32, error) {
	u, n, err := inject.ClipGet()
	if errors.Is(err, inject.ErrTooLong) {
		err = svcpipe.ErrClipTooLong
	}
	return u, n, err
}
