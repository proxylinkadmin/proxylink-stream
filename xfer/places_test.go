// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/places.json: what each of the two programs says of a change in a place, judged
// on the RESOLVED path. names.json and names-managed.json hold what the words alone say, in
// all the copies of the rules; these rows are the PC's alone, and both programs read the one
// file. Written by hand.
type placeFixture struct {
	Disks map[string]struct {
		FS        string
		Removable bool
		USB       bool
		Free      uint64
		Total     uint64
	}
	Folders, Files []string
	Links          map[string]string // a junction, and where it leads
	Mounted        map[string]string // a folder where the volume of a disk begins
	People         map[string]string // whose profile is where
	Rows           []struct {
		What    string
		Act     string // copy, folder, rename, delete (a full folder: with everything in it)
		At      string // the item; for "known:" words in In, its name only
		In      string // the folder as it is signed; "" = the one At is in
		To      string // rename
		Size    uint64 // copy
		Desktop string // the Desktop is there
		Without string // this folder is not on the disk
		Managed string
		Support string
	}
}

func placesFS(t *testing.T, fx placeFixture) *MemFS {
	fs := newRig(t).fs
	fs.Mounted = map[string]*Volume{}
	for k, d := range fx.Disks {
		v := &Volume{FS: d.FS, Removable: d.Removable, USB: d.USB, Free: d.Free, Total: d.Total}
		if len(k) == 1 {
			fs.Volumes[k[0]] = v
			fs.Mkdir(k + `:\`)
		}
		for p, disk := range fx.Mounted {
			if disk == k {
				v.Serial = 0x5eed
				fs.Mounted[strings.ToLower(p)] = v
			}
		}
	}
	fs.People = fx.People
	fs.Act.Bins = func(p string) BinState { // as on Windows: only a fixed disk has one
		v := fs.Volumes[p[0]]
		return BinState{Root: p[:3], Fixed: v != nil && !v.Removable, Total: 200 << 30}
	}
	fs.ReadOnly = nil // an administrator with all rights: only our rules refuse
	const home = `C:\Users\anna`
	fs.KnownF[knownProfile], fs.KnownF[knownRoamingData], fs.KnownF[knownLocalData] = home, home+`\AppData\Roaming`, home+`\AppData\Local`
	for _, p := range fx.Folders {
		fs.Mkdir(p)
	}
	for _, p := range fx.Files {
		fs.Mkdir(parentOf(p))
		fs.Put(p, []byte("x"))
	}
	for a, to := range fx.Links {
		fs.Aliases[a] = to
	}
	return fs
}

// Nobody can say whose folders are where: nothing is changed anywhere.
func TestNoChangeWithoutTheListOfPeople(t *testing.T) {
	fs := newRig(t).fs
	fs.PeopleErr = ErrDenied
	h := &helperState{fs: fs}
	if r := h.openUp(KnownDownloads, "a.txt", 5, 0, false); r != HelperFailed {
		t.Errorf("a copy: %v", r)
	}
	if r := h.mkdir(KnownDownloads, "a", ""); r != HelperFailed {
		t.Errorf("a new folder: %v", r)
	}
}

func TestThePlacesFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/places.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx placeFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Rows) < 10 {
		t.Fatal("the fixture is too small")
	}
	for _, c := range fx.Rows {
		fs := placesFS(t, fx)
		if c.Desktop != "" {
			fs.KnownF[KnownDesktop] = c.Desktop
		}
		if c.Without != "" {
			fs.Move(c.Without, `C:\was there`)
		}
		folder, name := c.In, lastPart(c.At)
		if folder == "" {
			if folder = parentOf(c.At); len(folder) == 2 {
				folder += `\`
			}
		}
		before := strings.Join(fs.Paths(), "|")
		h := &helperState{fs: fs}
		var r Result
		switch c.Act {
		case "copy":
			r = h.openUp(folder, name, c.Size, 0, false)
			if fd, ok := h.upDir.(*memDir); ok && fd.vol.FS == "NTFS" == h.unmarked {
				t.Errorf("%s: %s: without the mark: %v", c.What, c.At, h.unmarked)
			}
			h.closeUp(true)
		case "folder":
			r = h.mkdir(folder, name, "")
		case "rename", "delete":
			tr := fs.Signed(Transfer{Dir: Rename, Folder: folder, Name: name, NewName: c.To}, c.At)
			if tr.Kind == 0 {
				t.Fatalf("%s: %s is not on the disk", c.What, c.At)
			}
			if c.Act == "delete" {
				tr.Dir = Delete
				if tr.Kind == KindFolder && !supportRules {
					tr.Flags = FlagWhole
				}
			}
			d, err := fs.OpenDir(parentOf(c.At) + `\`)
			if err != nil {
				d, err = fs.OpenDir(parentOf(c.At))
			}
			if err != nil {
				t.Fatal(err)
			}
			tr.ItemID = ItemFileID(d.FileSystem(), uint32(tr.ItemID>>32), uint32(tr.ItemID)) // as a list gives it: none on FAT
			r = Act(fs, tr, d.Volume(), time.Now())
		default:
			t.Fatalf("%s: what is %q", c.What, c.Act)
		}
		if want := strict(c.Support, c.Managed); r.String() != want {
			t.Errorf("%s: %s %s: %v, want %s", c.What, c.Act, c.At, r, want)
		}
		if after := strings.Join(fs.Paths(), "|"); r != OK && after != before {
			t.Errorf("%s: %v, and something changed:\n%s\n%s", c.What, r, before, after)
		}
	}
}
