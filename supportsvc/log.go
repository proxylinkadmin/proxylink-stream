// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"log"
	"os"
	"path/filepath"

	"github.com/proxylinkadmin/proxylink-stream/logcap"
)

// The two logs, in the own folder, never past logcap.Max. They go with the folder when the tool
// removes it.
const (
	ServiceLog = "service.log"
	WorkerLog  = "worker.log"
)

type Log struct {
	*log.Logger
	File *os.File // nil: it could not be opened, and nothing is written
}

func OpenLog(name string) *Log {
	f, err := logcap.Open(filepath.Join(Folder, name), logcap.Max)
	if err != nil {
		return &Log{Logger: log.New(os.Stderr, "", log.LstdFlags|log.Lmicroseconds)}
	}
	return &Log{Logger: log.New(f, "", log.LstdFlags|log.Lmicroseconds), File: f.OSFile()}
}
