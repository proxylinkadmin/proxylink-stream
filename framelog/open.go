// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package framelog

import (
	"os"
	"path/filepath"
	"strings"
)

// MaxFile: past this size at open, frames.log is moved to frames.old.log
// (replacing the one before) and a new one is begun.
const MaxFile = 64 << 20

// OpenAppend opens the frame log for a new worker WITHOUT truncating it
// (each crash's new worker opened it with O_TRUNC and erased the log of
// the session that crashed). A file already over max is moved aside first,
// to <name>.old<ext>; rotated says so.
func OpenAppend(path string, max int64) (f *os.File, rotated bool, err error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > max {
		ext := filepath.Ext(path)
		old := strings.TrimSuffix(path, ext) + ".old" + ext
		if err := os.Rename(path, old); err != nil {
			return nil, false, err
		}
		rotated = true
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	return f, rotated, err
}
