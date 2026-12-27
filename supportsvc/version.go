// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import "regexp"

// Version of a support build. A release tag support-vX.Y.Z of this repository carries Version = "X.Y.Z"
// here, so the plain build command gives the release's bytes.
var Version = "0.2.0"

// VersionRE: a support build's version. Unlike a managed PC's release it may end in -lab (a test build).
var VersionRE = regexp.MustCompile(`\A\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\d{1,3})?(-lab)?\z`)
