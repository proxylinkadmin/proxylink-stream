// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package inject

import (
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The names of every Windows call that injects input, touches the clipboard,
// raises Ctrl+Alt+Del, hooks or blocks input (split so this file does not
// trip over itself). The view-only test of the capture package had the list;
// here it covers the WHOLE module.
var forbidden = []string{
	"Send" + "Input", "keybd" + "_event", "mouse" + "_event", "SetWindows" + "Hook", "Open" + "Clipboard",
	"GetClipboard" + "Data", "SetClipboard" + "Data", "Send" + "SAS", "SetCursor" + "Pos", "Post" + "Message",
	"Send" + "Message", "Block" + "Input", "RegisterRawInput" + "Devices", "GetAsyncKey" + "State", "sas" + ".dll",
	"Empty" + "Clipboard",
}

func goFiles(t *testing.T) []string {
	var out []string
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") && p != "..") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 100 {
		t.Fatalf("only %d files: the scan is looking in the wrong place", len(out))
	}
	return out
}

// Input APIs are named ONLY in package inject, and there only in
// files built for Windows WITH the tag "input".
func TestInputCallsLiveOnlyInInjectBehindTheTag(t *testing.T) {
	self, _ := filepath.Abs("builds_test.go")
	for _, f := range goFiles(t) {
		if abs, _ := filepath.Abs(f); abs == self {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		var named []string
		for _, w := range forbidden {
			if strings.Contains(src, w) {
				named = append(named, w)
			}
		}
		if len(named) == 0 {
			continue
		}
		inInject := filepath.Base(filepath.Dir(f)) == "inject"
		head, _, _ := strings.Cut(src, "\npackage ")
		tagged := strings.Contains(head, "\n//go:build windows && input\n") || strings.Contains(head, "\n//go:build windows && input && support\n") ||
			strings.Contains(head, "\n//go:build windows && input && !support\n")
		doc := filepath.Base(f) == "doc.go" // the package comment names what the package does
		if !inInject || !(tagged || doc) {
			t.Errorf("%s names %v: only package inject's files built with -tags input may", f, named)
		}
	}
}

// The view-only Windows build compiles none of inject's input files; the
// input build compiles all of them.
func TestTheViewOnlyBuildHasNoInputFiles(t *testing.T) {
	files := func(tags ...string) []string {
		c := build.Default
		c.GOOS, c.GOARCH, c.BuildTags, c.CgoEnabled = "windows", "amd64", tags, false
		p, err := c.ImportDir(".", 0)
		if err != nil {
			t.Fatal(err)
		}
		f := append([]string(nil), p.GoFiles...)
		sort.Strings(f)
		return f
	}
	if got := strings.Join(files(), ","); got != "clipfiles_none.go,doc.go,none.go" {
		t.Fatalf("view-only build compiles %s", got)
	}
	if got := strings.Join(files("input"), ","); got != "clip_windows.go,clipfiles_windows.go,clipmarked_windows.go,clipmarks_windows.go,copied_windows.go,doc.go,inject_windows.go,lock_windows.go,sas_windows.go" {
		t.Fatalf("input build compiles %s", got)
	}
	if got := strings.Join(files("support", "input"), ","); got != "clip_windows.go,clipfiles_none.go,clipmarked_windows.go,clipmarks_windows.go,doc.go,inject_windows.go,lock_windows.go,sas_windows.go" {
		t.Fatalf("support build compiles %s", got)
	}
}

// Nothing of ours ever WRITES the SoftwareSASGeneration policy, or any
// registry value. The one file that names the policy opens its key for
// QUERY_VALUE and reads one integer.
func TestNoRegistryWriteAnywhere(t *testing.T) {
	writes := regexp.MustCompile(`RegSetValue|RegCreateKey|RegDeleteValue|RegDeleteKey|registry\.CreateKey|registry\.DeleteKey|\.Set(DWord|QWord|String|ExpandString|Strings|Binary)Value\(|\.DeleteValue\(|registry\.SET_VALUE|registry\.ALL_ACCESS|registry\.WRITE|KEY_SET_VALUE|KEY_ALL_ACCESS|KEY_WRITE`)
	policy := "Software" + "SASGeneration"
	self, _ := filepath.Abs("builds_test.go")
	for _, f := range goFiles(t) {
		if abs, _ := filepath.Abs(f); abs == self {
			continue
		}
		b, _ := os.ReadFile(f)
		src := string(b)
		if m := writes.FindString(src); m != "" {
			t.Errorf("%s: %q: no registry write is allowed anywhere in the PC binary", f, m)
		}
		if strings.Contains(src, policy) {
			switch filepath.ToSlash(f) {
			case "../inject/sas_windows.go":
				if !strings.Contains(src, `registry.QUERY_VALUE)`) || !strings.Contains(src, `GetIntegerValue("`+policy+`")`) {
					t.Errorf("%s: the policy is named but not only read", f)
				}
			case "../inject/doc.go":
			default:
				t.Errorf("%s names %s: only inject/sas_windows.go may, to read it", f, policy)
			}
		}
	}
}

// What a technician pastes carries Windows' three marks against the clipboard's history and its copy in the cloud, before
// the text itself, in the managed and in the support program. That Windows heeds them, only Windows can show.
func TestEveryPutMarksItsText(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	marked, plain := read("clipmarked_windows.go"), read("clip_windows.go")
	if !strings.Contains(read("clipmarks_windows.go"), `[]string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"}`) {
		t.Error("the put does not carry the three marks")
	}
	// Everything is allocated first, the text last; then open, empty (and look at what it said), set; and empty
	// again when one is refused.
	at := 0
	for _, step := range []string{"range clipMarks", "global([]uint16{0})", "global(units)", "block{cfUnicodeText, h})", ":= open()",
		"if r, _, e := procEmptyClipboard.Call(); r == 0 {", "procSetClipboardData.Call(blocks[0].format, blocks[0].h); r == 0 {\n\t\t\tprocEmptyClipboard.Call()\n\t\t\treturn "} {
		i := strings.Index(marked[at:], step)
		if i < 0 {
			t.Fatalf("the put: no %q, or not in its place", step)
		}
		at += i + len(step)
	}
	if strings.HasPrefix(marked, "//go:build windows && input && support") || strings.Contains(plain, "procSetClipboardData.Call(") {
		t.Error("there is a put without the marks")
	}
	for f, call := range map[string]string{"support.go": "inject.ClipPutMarked, clipGet)", "main.go": "inject.ClipPutMarked, clipGet, inject.Lock)"} {
		if main := read("../cmd/streamer/" + f); !strings.Contains(main, call) || strings.Contains(main, "inject.ClipPut,") {
			t.Errorf("%s: its helper does not use the marked put", f)
		}
	}
}

// The same for the files, the picture and the long text on a managed PC: emptying the clipboard does not empty the history
// either. One way to the clipboard, and the marks come before the content.
func TestAPasteKeepsOutOfTheClipboardHistory(t *testing.T) {
	b, err := os.ReadFile("clipfiles_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	at := 0
	for _, step := range []string{"func putBlocks(", "range clipMarks", "named(name, make([]byte, 4))", "append(marks, pieces...)", "range pieces", ":= open()", "procSetClipboardData.Call("} {
		i := strings.Index(src[at:], step)
		if i < 0 {
			t.Fatalf("no %q, or not in its place", step)
		}
		at += i + len(step)
	}
	if strings.Count(src, "procSetClipboardData.Call(") != 1 || strings.Count(src, "return putBlocks(") != 3 {
		t.Error("something goes on the clipboard another way")
	}
}
