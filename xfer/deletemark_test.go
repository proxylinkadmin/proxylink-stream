// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"errors"
	"testing"
)

type deleteMark interface {
	MarkDelete() error
	ClearDelete() error
}

// A marked part is gone when its handle closes, an unmarked one stays, and the order is the one
// Windows allows: the internet mark before the delete mark, the rename after it is cleared.
func TestDeleteMark(t *testing.T) {
	const part, final = dl + `\a.txt` + PartSuffix, dl + `\a.txt`
	begin := func() (*MemFS, PartFile, deleteMark) {
		t.Helper()
		fs := newRig(t).fs
		d, err := fs.OpenDir(dl)
		if err != nil {
			t.Fatal(err)
		}
		f, err := d.CreateNew("a.txt" + PartSuffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.WriteStream("Zone.Identifier", []byte(MotW)); err != nil {
			t.Fatal(err)
		}
		return fs, f, f.(deleteMark)
	}
	is := func(fs *MemFS, p string, want bool) {
		t.Helper()
		if _, ok := fs.Get(p); ok != want {
			t.Errorf("%s: there=%v, want %v", p, ok, want)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("unmarked stays", func(t *testing.T) {
		fs, f, _ := begin()
		f.Close()
		is(fs, part, true)
	})
	t.Run("marked goes", func(t *testing.T) {
		fs, f, m := begin()
		ok(m.MarkDelete())
		_, err := f.WriteAt([]byte("data"), 0)
		ok(err)
		is(fs, part, true)
		f.Close()
		is(fs, part, false)
	})
	t.Run("cleared stays", func(t *testing.T) {
		fs, f, m := begin()
		ok(m.MarkDelete())
		ok(m.ClearDelete())
		f.Close()
		is(fs, part, true)
	})
	t.Run("the whole order", func(t *testing.T) {
		fs, f, m := begin()
		ok(m.MarkDelete())
		_, err := f.WriteAt([]byte("data"), 0)
		ok(err)
		if f.HasStream("Zone.Identifier") {
			t.Error("a stream was opened while the part is marked")
		}
		if err := f.WriteStream("Zone.Identifier", []byte(MotW)); !errors.Is(err, ErrDenied) {
			t.Errorf("a stream written while marked: %v", err)
		}
		if err := f.Rename("a.txt", false); !errors.Is(err, ErrDenied) {
			t.Errorf("a rename while marked: %v", err)
		}
		ok(m.ClearDelete())
		if !f.HasStream("Zone.Identifier") {
			t.Error("the internet mark is gone")
		}
		ok(f.Rename("a.txt", false))
		f.Close()
		f.Close()
		is(fs, final, true)
		is(fs, part, false)
	})
}
