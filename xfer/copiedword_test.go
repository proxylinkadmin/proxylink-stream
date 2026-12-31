// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// testdata/copied.json: the word of what is copied on the PC and the seal on its answer, for the page's and the server's
// copies. Written like the other fixtures (fixture_gen_test.go).

type copiedRow struct {
	Folder   string `json:"folder"`
	Name     string `json:"name"`
	Size     uint64 `json:"size"`
	What     string `json:"what"`     // picture | text; "" = names no copy
	N        uint32 `json:"n"`        // of the copy
	Download string `json:"download"` // "" = may be fetched, or why not
	Word     string `json:"word"`     // FolderWord
}

type copiedList struct {
	Folder string `json:"folder"`
	List   bool   `json:"list"`
	Key    uint64 `json:"key"`
}

type copiedSeal struct {
	About   string `json:"about"`
	Key     string `json:"key"`
	Session string `json:"session"`
	Seq     uint64 `json:"seq"`
	Folder  string `json:"folder"`
	Kind    byte   `json:"kind"`
	N       uint32 `json:"n"`
	Content string `json:"content"` // hex
	Answer  string `json:"answer"`  // hex: the seal, the kind, the number, the content
}

type copiedFixture struct {
	About string       `json:"about"`
	Items []copiedRow  `json:"items"`
	Lists []copiedList `json:"lists"`
	Seals []copiedSeal `json:"seals"`
}

func buildCopiedFixture() copiedFixture {
	fx := copiedFixture{About: "What is copied ON the PC: the folder word of a list and of a download, and the PC's seal PLFC1 on its answer. Made by xfer/copiedword_test.go. The key is made up for this file."}
	add := func(folder, name string, size uint64) {
		what, n, _ := CopiedItem(folder)
		fx.Items = append(fx.Items, copiedRow{folder, name, size, [...]string{"", "files", "picture", "text"}[what], n, CheckCopiedDownload(folder, name, size), FolderWord(folder)})
	}
	add(`known:copied\7\picture`, ClipPictureName, 1)
	add(`known:copied\999999999\picture`, ClipPictureName, MaxClipPicture)
	add(`known:copied\7\picture`, ClipPictureName, MaxClipPicture+1)
	add(`known:copied\7\picture`, ClipPictureName, 0)
	add(`known:copied\7\picture`, "Picture.png", 1)
	add(`known:copied\7\picture`, ClipTextName, 1)
	add(`known:copied\7\text`, ClipTextName, MaxClipTextBytes)
	add(`known:copied\7\text`, ClipTextName, MaxClipTextBytes+1)
	add(`known:copied\7\text`, ClipTextName, 0)
	add(`known:copied\7\text`, ClipPictureName, 1)
	for _, f := range []string{`known:copied`, `known:copied\7`, `known:copied\0\text`, `known:copied\07\text`, `known:copied\1000000000\text`, `known:copied\-1\text`,
		`known:copied\1\Text`, `known:copied\1\text\`, `known:copied\1\text\x`, `known:copied\1\files`, `known:copied\١\text`, `Known:copied\1\text`, `known:copied/1/text`,
		`known:downloads\copied\1\text`, `known:copied\..\text`} {
		add(f, ClipTextName, 3)
	}
	for _, f := range []string{`known:copied\0`, `known:copied\1`, `known:copied\9007199254740991`, `known:copied\9999999999999999`, `known:copied\10000000000000000`,
		`known:copied\00`, `known:copied\01`, `known:copied\`, `known:copied`, `known:copied\-1`, `known:copied\+1`, `known:copied\1a`, `known:copied\1\text`, `known:copied\1\`,
		`Known:copied\1`, `known:clipboard\1`, `known:copied\1 `} {
		k, ok := CopiedKey(f)
		fx.Lists = append(fx.Lists, copiedList{f, ok, k})
	}
	key, session := bytes.Repeat([]byte{0x42}, 32), sid("0f8fad5bd9cb469fa16570867728950e")
	seal := func(about string, seq uint64, folder string, kind byte, n uint32, content []byte) {
		said := append(binary.BigEndian.AppendUint32([]byte{kind}, n), content...)
		fx.Seals = append(fx.Seals, copiedSeal{about, hex.EncodeToString(key), "0f8fad5bd9cb469fa16570867728950e", seq, folder, kind, n, hex.EncodeToString(content),
			hex.EncodeToString(append(CopiedTag(key, session, seq, folder, said), said...))})
	}
	files, _ := json.Marshal(struct {
		Folders []string     `json:"dirs"`
		E       []CopiedFile `json:"e"`
		More    int          `json:"more,omitempty"`
	}{[]string{`C:\Users\anna\Documents`, `\\server\share`}, []CopiedFile{
		{Name: "Τιμολόγιο.pdf", Size: 14_000_000, Modified: time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)},
		{Name: "Invoices", Dir: true, Modified: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)},
		{Folder: 1, Name: "plan.docx", Why: "network_path"}}, 2})
	meta := append(binary.BigEndian.AppendUint64(nil, 5_000_000), bytes.Repeat([]byte{7}, 32)...)
	seal("nothing", 1, `known:copied\0`, CopyNone, 0, nil)
	seal("files", 2, `known:copied\41`, CopyFiles, 0, files)
	seal("a picture", 3, `known:copied\42`, CopyPicture, 9, meta)
	seal("a long text", 1<<40, `known:copied\9007199254740991`, CopyText, MaxPaste, append(binary.BigEndian.AppendUint64(nil, 12_001), bytes.Repeat([]byte{8}, 32)...))
	seal("only a program can use it", 5, `known:copied\43`, CopyProgram, 0, nil)
	seal("our own paste", 6, `known:copied\0`, CopyOurs, 0, nil)
	seal("too big", 7, `known:copied\44`, CopyTooBig, 0, nil)
	return fx
}

const copiedFile = "testdata/copied.json"

func TestTheCopiedWordIsAsTheFixtureSays(t *testing.T) {
	want := marshalFixture(buildCopiedFixture())
	if os.Getenv("XFER_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile(copiedFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(copiedFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatal(copiedFile + " is not what this code makes: write it again (XFER_WRITE_FIXTURES=1) and read the diff")
	}
	good, lists := 0, 0
	for _, r := range buildCopiedFixture().Items {
		if r.Download == "" {
			good++
		}
		if (r.What == "") != (r.Word != "the clipboard") {
			t.Errorf("%q: what %q, word %q", r.Folder, r.What, r.Word)
		}
	}
	for _, r := range buildCopiedFixture().Lists {
		if r.List {
			lists++
		}
	}
	if good != 3 || lists != 4 {
		t.Errorf("%d downloads and %d lists are good, want 3 and 4", good, lists)
	}
}

// The word is for a list and a download and for nothing else, by every rule that takes a folder.
func marshalFixture(v any) []byte {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestTheCopiedWordIsNoFolder(t *testing.T) {
	for _, f := range []string{`known:copied`, `known:copied\7`, `known:copied\7\picture`, `known:copied\7\text`} {
		for name, r := range map[string]string{"CheckFolder": CheckFolder(f), "CheckListFolder": CheckListFolder(f), "CheckUploadFolder": CheckUploadFolder(f),
			"CheckItem": CheckItem(f, "a.txt", KindFile), "CheckRename": CheckRename(f, "a.txt", "b.txt", KindFile), "CheckClipUpload": CheckClipUpload(f, "text.txt", 3)} {
			if r == "" {
				t.Errorf("%s takes %q", name, f)
			}
		}
		if UnderKnown(f) || IsKnownFolder(f) || baseOf(f, f+`\x`) {
			t.Errorf("%q counts as a known folder or a copy's target", f)
		}
	}
	ok := Transfer{Device: "t1", Link: 2, Session: [16]byte{3}, ID: 4, Dir: Down, Folder: `known:copied\7\text`, Name: ClipTextName, Size: 5, Cap: MaxCap}
	check := func(what string, want bool, change func(*Transfer)) {
		t.Helper()
		c := ok
		change(&c)
		if err := c.Check("t1", 2, [16]byte{3}); (err == nil) != want {
			t.Errorf("%s: %v", what, err)
		}
	}
	check("a text", true, func(*Transfer) {})
	check("a picture", true, func(c *Transfer) { c.Folder, c.Name = `known:copied\7\picture`, ClipPictureName })
	check("an upload", false, func(c *Transfer) { c.Dir = Up })
	check("replace", false, func(c *Transfer) { c.Replace = true })
	check("a resume", false, func(c *Transfer) { c.Offset, c.ResumeOf = 1, 1 })
	check("a new folder", false, func(c *Transfer) { c.Dir, c.Size, c.Cap, c.Name = MakeFolder, 0, 0, "x" })
	check("a rename", false, func(c *Transfer) { c.Dir, c.Size, c.Cap, c.Kind, c.NewName = Rename, 0, 0, KindFile, "b.txt" })
	check("in a folder copy", false, func(c *Transfer) { c.Base = uint16(len(KnownCopied)) })
	check("the list's word", false, func(c *Transfer) { c.Folder = `known:copied\7` })
	check("another name", false, func(c *Transfer) { c.Name = "passwords.txt" })
	check("too large", false, func(c *Transfer) { c.Size = MaxClipTextBytes + 1 })
}
