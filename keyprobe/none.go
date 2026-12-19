// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !(windows && input)

package keyprobe

import (
	"errors"

	"github.com/proxylinkadmin/proxylink-stream/keyfield"
)

// The view-only build and every build off Windows: nothing looks at the focused element, so every
// key is acknowledged with no field bit (ingest keeps no code for it).

const Available = false

var ErrNotInThisBuild = errors.New("keyprobe: not in this build (built without -tags input, or not for Windows)")

// Windows: refuses here; a probe started with it answers NotKnown to everything.
func Windows() (Reader, func(), error) {
	return func() keyfield.Field { return keyfield.NotKnown }, nil, ErrNotInThisBuild
}
