// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/json"
	"os"
	"testing"
)

type nameFixture struct {
	Names []struct {
		Name, Check, Upload string
		FolderName          string `json:"folder_name"`
	} `json:"names"`
	Folders []struct {
		Folder, Check, Upload, Word string
	} `json:"folders"`
}

// The fixture of this program's name and folder rules (tables_test.go). Of the
// strict one, names.json: this Go copy, and the browser page's and the
// server's copies on the other side, must all answer it.
func loadNameFixture(t *testing.T) nameFixture {
	t.Helper()
	b, err := os.ReadFile(namesFile())
	if err != nil {
		t.Fatal(err)
	}
	var f nameFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Names) < 50 || len(f.Folders) < 30 {
		t.Fatal("the fixture is too small")
	}
	return f
}

func TestTheNameFixtureIsGos(t *testing.T) {
	f := loadNameFixture(t)
	for _, c := range f.Names {
		if got := CheckName(c.Name); got != c.Check {
			t.Errorf("CheckName(%q) = %q, fixture %q", c.Name, got, c.Check)
		}
		if got := CheckUploadName(c.Name); got != c.Upload {
			t.Errorf("CheckUploadName(%q) = %q, fixture %q", c.Name, got, c.Upload)
		}
		if got := CheckFolderName(c.Name); got != c.FolderName {
			t.Errorf("CheckFolderName(%q) = %q, fixture %q", c.Name, got, c.FolderName)
		}
	}
	for _, c := range f.Folders {
		if got := CheckFolder(c.Folder); got != c.Check {
			t.Errorf("CheckFolder(%q) = %q, fixture %q", c.Folder, got, c.Check)
		}
		if got := CheckUploadFolder(c.Folder); got != c.Upload {
			t.Errorf("CheckUploadFolder(%q) = %q, fixture %q", c.Folder, got, c.Upload)
		}
		if got := FolderWord(c.Folder); got != c.Word {
			t.Errorf("FolderWord(%q) = %q, fixture %q", c.Folder, got, c.Word)
		}
	}
}
