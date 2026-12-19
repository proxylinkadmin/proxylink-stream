// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

const dl = `C:\Users\anna\Downloads`

func TestUploadEndToEnd(t *testing.T) {
	rg := newRig(t)
	rg.start()
	data := randBytes(3<<20 + 12345)
	id, r := rg.upload(data, upOpts{folder: KnownDownloads, name: "setup.exe"})
	if r != OK {
		t.Fatalf("upload: %v", r)
	}
	got, ok := rg.fs.Get(dl + `\setup.exe`)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("the file on the PC is not the file sent")
	}
	if m, ok := rg.fs.Stream(dl+`\setup.exe`, "Zone.Identifier"); !ok || string(m) != MotW {
		t.Fatalf("Mark of the Web missing or wrong: %q", m)
	}
	if _, ok := rg.fs.Get(dl + `\setup.exe` + PartSuffix); ok {
		t.Fatal("a part file was left")
	}
	if rg.fs.WroteUnmarked != 0 {
		t.Fatal("data was written before the Mark of the Web")
	}
	row := rg.auth.Row(id)
	if row.State != "done" || row.SHA256 != sha256.Sum256(data) || row.BytesDone != uint64(len(data)) {
		t.Fatalf("row: %+v", row)
	}
	a := rg.auth.AuditText()
	if !strings.Contains(a, `stream_file_upload_started by u1 on pc-test-1: "setup.exe" in Downloads`) ||
		!strings.Contains(a, `stream_file_uploaded by u1 on pc-test-1: "setup.exe" in Downloads, 3158073 bytes verified`) {
		t.Fatalf("audit:\n%s", a)
	}
	if strings.Contains(a, `anna`) || strings.Contains(a, `\`) {
		t.Fatalf("the audit text holds a path:\n%s", a)
	}
}

func TestDownloadEndToEnd(t *testing.T) {
	rg := newRig(t)
	data := randBytes(2<<20 + 77)
	rg.fs.Put(dl+`\minidump.dmp`, data)
	rg.start()
	id, r, got := rg.download(KnownDownloads, "minidump.dmp", uint64(len(data)))
	if r != OK || !bytes.Equal(got, data) {
		t.Fatalf("download: %v, %d of %d bytes", r, len(got), len(data))
	}
	h, ok := rg.auth.DownloadHash(rg.sid, "u1", id)
	if !ok || h != sha256.Sum256(data) {
		t.Fatal("the app host does not give the PC's hash, or it differs")
	}
	if !strings.Contains(rg.auth.AuditText(), "stream_file_downloaded by u1 on pc-test-1: \"minidump.dmp\" in Downloads, 2097229 bytes the PC reported") {
		t.Fatalf("audit:\n%s", rg.auth.AuditText())
	}
}

func TestListingIsOpaqueAndAuthenticated(t *testing.T) {
	rg := newRig(t)
	rg.fs.Put(dl+`\a.txt`, []byte("x"))
	rg.start()
	r, b := rg.list(1, KnownDownloads, rg.inputKey)
	if r != OK {
		t.Fatalf("list: %v", r)
	}
	var v struct{ E []Entry }
	if err := json.Unmarshal(b, &v); err != nil || len(v.E) != 2 {
		t.Fatalf("listing %s: %v", b, err)
	}
	// a forged MAC (the edge has no input key): nothing listed
	r, b = rg.list(2, KnownDownloads, randBytes(32))
	if r != BadMAC || len(b) != 0 {
		t.Fatalf("forged list: %v %q", r, b)
	}
	// a replayed seq
	if r, _ := rg.list(1, KnownDownloads, rg.inputKey); r != Replayed {
		t.Fatalf("replayed list: %v", r)
	}
}
