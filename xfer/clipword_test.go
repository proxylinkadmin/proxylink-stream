// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// clipRow: the word of a paste, for the page's and the server's copies (testdata/names.json, `clip`).
type clipRow struct {
	Folder string `json:"folder"`
	Name   string `json:"name"`
	Size   uint64 `json:"size"`
	What   string `json:"what"` // files | picture | text; "" = the word names nothing
	Upload string `json:"upload"`
	Word   string `json:"word"`
}

func buildClipRows() []clipRow {
	var out []clipRow
	add := func(folder, name string, size uint64) {
		what, _, _ := ClipFolder(folder)
		out = append(out, clipRow{folder, name, size, [...]string{"", "files", "picture", "text"}[what], CheckClipUpload(folder, name, size), FolderWord(folder)})
	}
	add(`known:clipboard\1`, "one.txt", 3)
	add(`known:clipboard\999999999`, "Τιμολόγιο Δεκεμβρίου.pdf", 0)
	add(`known:clipboard\7`, "x.dll", 1)
	add(`known:clipboard\7`, "x.lnk", 1)
	add(`known:clipboard\7`, "a\u202Eb.txt", 1)
	add(`known:clipboard\7`, "picture.png", 5)
	add(`known:clipboard\7`, "a.txt"+PartSuffix, 5)
	add(`known:clipboard\7\picture`, "picture.png", 1)
	add(`known:clipboard\7\picture`, "picture.png", MaxClipPicture)
	add(`known:clipboard\7\picture`, "picture.png", MaxClipPicture+1)
	add(`known:clipboard\7\picture`, "picture.png", 0)
	add(`known:clipboard\7\picture`, "Picture.png", 1)
	add(`known:clipboard\7\picture`, "text.txt", 1)
	add(`known:clipboard\7\text`, "text.txt", MaxClipTextBytes)
	add(`known:clipboard\7\text`, "text.txt", MaxClipTextBytes+1)
	add(`known:clipboard\7\text`, "passwords.txt", 1)
	for _, f := range []string{`known:clipboard`, `known:clipboard\`, `known:clipboard\0`, `known:clipboard\07`, `known:clipboard\-1`, `known:clipboard\+1`,
		`known:clipboard\1000000000`, `known:clipboard\1a`, `known:clipboard\١`, `known:clipboard\1\`, `known:clipboard\1\Picture`, `known:clipboard\1\other`,
		`known:clipboard\1\text\more`, `known:clipboard\..\1`, `known:clipboards\1`, `Known:clipboard\1`, `known:downloads\clipboard\1`, `known:clipboard/1`} {
		add(f, "one.txt", 3)
	}
	return out
}

func TestTheClipboardWordIsAsTheFixtureSays(t *testing.T) {
	raw, err := os.ReadFile(namesFile())
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Clip []clipRow `json:"clip"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Clip, buildClipRows()) {
		t.Fatal("clip of " + namesFile() + " is not what this code makes: write it again and read the diff")
	}
	good := 0
	for _, r := range in.Clip {
		if r.Upload == "" {
			good++
		}
		if (r.What == "") != (r.Word != "the clipboard") {
			t.Errorf("%q: what %q, word %q", r.Folder, r.What, r.Word)
		}
	}
	want := 8 // a managed PC takes a .dll and a .lnk too
	if supportRules {
		want = 6
	}
	if good != want {
		t.Errorf("%d rows may be uploaded, want %d", good, want)
	}
}

// The word is for an upload and for nothing else, by every rule that takes a folder.
func TestTheClipboardWordIsNoFolder(t *testing.T) {
	for _, f := range []string{`known:clipboard`, `known:clipboard\7`, `known:clipboard\7\picture`, `known:clipboard\7\text`} {
		for name, r := range map[string]string{"CheckFolder": CheckFolder(f), "CheckListFolder": CheckListFolder(f), "CheckUploadFolder": CheckUploadFolder(f),
			"CheckItem": CheckItem(f, "a.txt", KindFile), "CheckRename": CheckRename(f, "a.txt", "b.txt", KindFile)} {
			if r == "" {
				t.Errorf("%s takes %q", name, f)
			}
		}
		if UnderKnown(f) || IsKnownFolder(f) || baseOf(f, f+`\x`) {
			t.Errorf("%q counts as a known folder or a copy's target", f)
		}
	}
}

// Transfer.Check: the signed shapes a paste may have.
func TestAPasteIsSignedAsAPlainNewUpload(t *testing.T) {
	ok := Transfer{Device: "t1", Link: 2, Session: [16]byte{3}, ID: 4, Dir: Up, Folder: `known:clipboard\7`, Name: "a.txt", Size: 5, Cap: MaxCap}
	check := func(what string, want bool, change func(*Transfer)) {
		t.Helper()
		c := ok
		change(&c)
		if err := c.Check("t1", 2, [16]byte{3}); (err == nil) != want {
			t.Errorf("%s: %v", what, err)
		}
	}
	if supportRules {
		if r := sameAnswer(ok, "t1", 2, [16]byte{3}); r != Fields {
			t.Errorf("the support program took a paste of files: %s", r)
		}
	} else if r := sameAnswer(ok, "t1", 2, [16]byte{3}); r != OK {
		t.Errorf("a managed PC refused a paste of files: %s", r)
	}
	check("files", true, func(*Transfer) {})
	check("a picture", true, func(c *Transfer) { c.Folder, c.Name = `known:clipboard\7\picture`, ClipPictureName })
	check("replace", false, func(c *Transfer) { c.Replace = true })
	check("a resume", false, func(c *Transfer) { c.Offset, c.ResumeOf = 1, 1 })
	check("a download", false, func(c *Transfer) { c.Dir = Down })
	check("a new folder", false, func(c *Transfer) { c.Dir, c.Size, c.Cap = MakeFolder, 0, 0 })
	check("a rename", false, func(c *Transfer) { c.Dir, c.Size, c.Cap, c.Kind, c.NewName = Rename, 0, 0, KindFile, "b.txt" })
	check("in a folder copy", false, func(c *Transfer) { c.Base = uint16(len(KnownClipboard)) })
	check("a picture of another name", false, func(c *Transfer) { c.Folder = `known:clipboard\7\picture` })
	check("too large a text", false, func(c *Transfer) {
		c.Folder, c.Name, c.Size = `known:clipboard\7\text`, ClipTextName, MaxClipTextBytes+1
	})
	if !strings.HasPrefix(ok.Folder, KnownClipboard) {
		t.Fatal("the word moved")
	}
}
