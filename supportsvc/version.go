// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import "regexp"

// Version of a support build, written in from its tag (tools/release/build-support.sh). A program
// without one refuses every config.
var Version = "dev"

// VersionRE: a support build's version. Unlike a managed PC's release it may end in -lab (a test build).
var VersionRE = regexp.MustCompile(`\A\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\d{1,3})?(-lab)?\z`)
