// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// countPart: how often the finished file is read, and what each read says.
type countPart struct {
	PartFile
	reads *int
	cut   bool
}

func (c countPart) ReadAt(b []byte, off int64) (int, error) {
	*c.reads++
	if c.cut {
		return 0, nil
	}
	return c.PartFile.ReadAt(b, off)
}

// A file over hashAsWritten is not read once more; its hash is that of the bytes Windows took, in their order.
func TestALargeFileIsHashedAsItIsWritten(t *testing.T) {
	data := randBytes(300_000)
	sum := sha256.Sum256(data)
	for _, c := range []struct {
		what  string
		large bool
		want  [32]byte
		cut   bool
		swap  bool // two blocks in the wrong order
		reads bool // the whole file was read
		word  Result
	}{
		{"large", true, sum, false, false, false, OK},
		{"large, another hash was signed", true, [32]byte{1}, false, false, false, Differs},
		{"large, the end is not on the disk", true, sum, true, false, false, Differs},
		{"large, not in order: the file itself is asked", true, sum, false, true, true, OK},
		{"small", false, sum, false, false, true, OK},
	} {
		fs := newRig(t).fs
		h := &helperState{fs: fs}
		if r := h.openUp(KnownDownloads, "big.iso", uint64(len(data)), 0, false); r != OK {
			t.Fatal(r)
		}
		if h.sum != nil {
			t.Fatal("a small file is hashed as it is written")
		}
		if c.large {
			h.sum = sha256.New()
		}
		reads := 0
		h.upFile = countPart{h.upFile, &reads, c.cut}
		var offs []int
		for o := 0; o < len(data); o += BlockMsg {
			offs = append(offs, o)
		}
		if c.swap {
			offs[1], offs[2] = offs[2], offs[1]
		}
		for _, o := range offs {
			b := data[o:min(o+BlockMsg, len(data))]
			if r, _ := h.do(HWrite, append(binary.BigEndian.AppendUint64(nil, uint64(o)), b...)); r != OK {
				t.Fatal(r)
			}
		}
		if r := h.finish(c.want[:], false); r != c.word {
			t.Errorf("%s: %v, want %v", c.what, r, c.word)
		}
		if (reads > 2) != c.reads && !c.cut {
			t.Errorf("%s: %d reads", c.what, reads)
		}
		if _, there := fs.Get(dl + `\big.iso`); there != (c.word == OK) {
			t.Errorf("%s: there: %v", c.what, there)
		}
		noParts(t, fs, c.what)
	}
	fs := newRig(t).fs
	h := &helperState{fs: fs}
	fs.Volumes['C'].Free, fs.Volumes['C'].Total = 1<<42, 1<<42
	if r := h.openUp(KnownDownloads, "big.iso", hashAsWritten+1, 0, false); r != OK || h.sum == nil {
		t.Errorf("over the size: %v, hashed as written: %v", r, h.sum != nil)
	}
	h.closeUp(true)
	if h.openUp(KnownDownloads, "big.iso", hashAsWritten, 0, false); h.sum != nil {
		t.Error("the size itself is not over it")
	}
}
