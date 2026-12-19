// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package logcap is a log file that never grows past a cap.
// worker.log and service.log were opened with O_APPEND and never cut: a
// worker restarted in a loop, or a stats line every 5 s for months, would
// grow them until somebody looked. Past the cap the file is cut to nothing
// and starts again with one line saying so. One writer per file (the
// service writes service.log, its one worker writes worker.log).
package logcap

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Max is the cap the streamer uses: 5 MB a file.
const Max = 5 << 20

type File struct {
	mu   sync.Mutex
	f    *os.File
	size int64
	max  int64
	cuts int
}

// Open opens (or creates) path and writes after what is there. A file
// already over the cap is cut at once.
//
// NOT O_APPEND: on Windows Go opens an O_APPEND file with FILE_APPEND_DATA
// and without write-data access, and the cut (SetEndOfFile) would then be
// refused. One writer per file, so a position kept by this handle is enough.
func Open(path string, max int64) (*File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	end, err := f.Seek(0, 2)
	if err != nil {
		f.Close()
		return nil, err
	}
	c := &File{f: f, size: end, max: max}
	if c.size > max {
		c.mu.Lock()
		err = c.cut()
		c.mu.Unlock()
		if err != nil {
			f.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *File) cut() error {
	if err := c.f.Truncate(0); err != nil {
		return err
	}
	if _, err := c.f.Seek(0, 0); err != nil {
		return err
	}
	c.cuts++
	n, err := fmt.Fprintf(c.f, "%s log cut at %d bytes (cap); older lines are gone\n", time.Now().UTC().Format(time.RFC3339), c.max)
	c.size = int64(n)
	return err
}

// Write appends p, cutting the file first when p would take it past the cap.
// A single write larger than the cap is shortened to the cap.
func (c *File) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	if c.size+int64(len(p)) > c.max {
		if err := c.cut(); err != nil {
			return 0, err
		}
		if room := c.max - c.size; int64(len(p)) > room {
			if room < 0 {
				room = 0
			}
			p = p[:room]
		}
	}
	w, err := c.f.Write(p)
	c.size += int64(w)
	if err != nil {
		return w, err
	}
	return n, nil
}

// Size: the bytes in the file now, as this writer counted them.
func (c *File) Size() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.size }

func (c *File) Close() error { return c.f.Close() }

// OSFile is the open file under the cap, for the worker's crash line
// (crashlog): a dying process writes one line straight to its handle,
// past this writer's count. The next Open sees the real size.
func (c *File) OSFile() *os.File { return c.f }
