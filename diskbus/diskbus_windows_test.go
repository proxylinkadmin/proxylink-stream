// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package diskbus

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTheDescriptorIsWindows(t *testing.T) {
	if at := unsafe.Offsetof(descriptor{}.Bus); at != 28 {
		t.Fatal(at)
	}
}

func TestWindowsAnswersForItsOwnDisk(t *testing.T) {
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if bus, err := Of(windows.Handle(f.Fd())); err != nil || bus == 0 {
		t.Fatal(bus, err)
	}
}
