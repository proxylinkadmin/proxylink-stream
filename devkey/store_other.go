// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package devkey

import (
	"errors"
	"os"
)

func prepare(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("devkey: the store is not a plain folder")
	}
	return os.Chmod(dir, 0o700)
}

func writeNew(path string, data []byte, secret bool) error {
	mode := os.FileMode(0o644)
	if secret {
		mode = 0o600
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

var errWindowsOnly = errors.New("devkey: Windows only")

// PrepareRoot and Ours act on Windows folders only.
func PrepareRoot() error { return errWindowsOnly }
func Ours(string) error  { return errWindowsOnly }

func readShared(path string) ([]byte, error) { return os.ReadFile(path) }
