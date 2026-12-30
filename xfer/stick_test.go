// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/sha256"
	"testing"
)

// A file on a stick with FAT32 or exFAT, from the first byte to its name. It has no internet mark there,
// and nowhere else may one be missing.
func TestACopyToAStick(t *testing.T) {
	if supportRules {
		t.Skip("no disk takes a file without the mark there (testdata/places.json)")
	}
	data := []byte("the installer")
	sum := sha256.Sum256(data)
	for _, c := range []struct {
		what string
		vol  Volume
		harm func(*helperState)
		want Result
	}{
		{"FAT32", Volume{FS: "FAT32", Removable: true}, nil, OK},
		{"exFAT", Volume{FS: "exFAT", Removable: true}, nil, OK},
		{"exFAT on a USB hard disk", Volume{FS: "exFAT", USB: true}, nil, OK},
		{"NTFS", Volume{FS: "NTFS", Removable: true}, nil, OK},
		{"NTFS, the mark was taken away", Volume{FS: "NTFS", Removable: true}, func(h *helperState) { delete(h.upFile.(*memPart).f.streams, "Zone.Identifier") }, NoMotW},
	} {
		fs := newRig(t).fs
		c.vol.Free, c.vol.Total = 2<<20, 1<<30
		fs.Volumes['E'] = &c.vol
		h := &helperState{fs: fs}
		if r := h.openUp(`E:\`, "setup.exe", uint64(len(data)), 0, false); r != OK {
			t.Fatalf("%s: %v", c.what, r)
		}
		if _, err := h.upFile.WriteAt(data, 0); err != nil {
			t.Fatal(err)
		}
		if c.harm != nil {
			c.harm(h)
		}
		r := h.finish(sum[:], false)
		got, there := fs.Get(`E:\setup.exe`)
		_, marked := fs.Stream(`E:\setup.exe`, "Zone.Identifier")
		if r != c.want || there != (r == OK) || r == OK && (string(got) != string(data) || marked != (c.vol.FS == "NTFS")) {
			t.Errorf("%s: %v, there: %v, marked: %v", c.what, r, there, marked)
		}
		if len(fs.Paths()) != map[bool]int{true: 1}[there] {
			t.Errorf("%s: left over: %v", c.what, fs.Paths())
		}
	}
}

// The mark cannot be written though the file system could keep it: refused, also on a stick.
func TestNTFSNeverGoesWithoutTheMark(t *testing.T) {
	fs := newRig(t).fs
	fs.NoStreamsForTest = true
	h := &helperState{fs: fs}
	if r := h.openUp(KnownDownloads, "a.txt", 5, 0, false); r != NoMotW || len(fs.Paths()) != 0 {
		t.Errorf("%v, left over: %v", r, fs.Paths())
	}
	if r := h.openUp(KnownDownloads, "a.txt", 5, 0, false); r != NoMotW {
		t.Errorf("the next one: %v", r)
	}
}

// Another program fills the disk while a copy runs: the word says it, no part stays and the
// next copy can start.
func TestADiskThatFillsWhileACopyRuns(t *testing.T) {
	if supportRules {
		t.Skip("its part goes by that program's own ends (ends_support_test.go)")
	}
	rg := newRig(t)
	rg.fs.Volumes['E'] = &Volume{FS: "exFAT", Removable: true, Full: true, Free: 2 << 20, Total: 1 << 30}
	h := &helperState{fs: rg.fs}
	open := func() Result { return h.openUp(`E:\`, "a.bin", 5, 0, false) }
	if r := open(); r != OK {
		t.Fatal(r)
	}
	if r, _ := h.do(HWrite, append(make([]byte, 8), "hello"...)); r != DiskFull || len(rg.fs.Paths()) != 0 {
		t.Fatalf("%v, left over: %v", r, rg.fs.Paths())
	}
	if r := open(); r != OK {
		t.Errorf("the next copy: %v", r)
	}
}
