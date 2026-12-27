// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/ed25519"
	"crypto/rand"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNameRules(t *testing.T) {
	cases := map[string]string{
		"report.pdf":               "",
		"Αναφορά 2026.xlsx":        "",
		"setup (1).exe":            "",
		"":                         RefEmpty,
		".":                        RefDots,
		"..":                       RefDots,
		"a:b":                      RefChar,
		"a.txt:Zone.Identifier":    RefChar,
		"a/b":                      RefChar,
		`a\b`:                      RefChar,
		"a?b":                      RefChar,
		"a*":                       RefChar,
		`a"b`:                      RefChar,
		"a<b>":                     RefChar,
		"a|b":                      RefChar,
		"invoice\u202efdp.exe":     RefInvisible, // RIGHT-TO-LEFT OVERRIDE
		"a\u200eb":                 RefInvisible, // LEFT-TO-RIGHT MARK
		"a\u2066b\u2069":           RefInvisible, // isolates
		"a\u200db":                 RefInvisible, // zero width joiner
		"a\u2028b":                 RefInvisible, // line separator (Zl)
		"a\u2029b":                 RefInvisible, // paragraph separator (Zp)
		"a\x00b":                   RefInvisible,
		"a\tb":                     RefInvisible,
		"a\ue000b":                 RefInvisible, // private use (Co)
		"a\U000e0001b":             RefInvisible, // language tag (Cf)
		"trailing.":                RefTrailing,
		"trailing ":                RefTrailing,
		"CON":                      RefReserved,
		"con.txt":                  RefReserved,
		"Nul.tar.gz":               RefReserved,
		"COM1":                     RefReserved,
		"lpt9.log":                 RefReserved,
		"COM¹.txt":                 RefReserved,
		"CON .txt":                 RefReserved,
		"CONIN$":                   RefReserved,
		"COM10":                    "",
		"console.log":              "",
		"x.proxylink-part":         RefPart,
		"x.PROXYLINK-PART":         RefPart,
		strings.Repeat("a", 255):   "",
		strings.Repeat("a", 256):   RefLong,
		strings.Repeat("😀", 127):   "", // 254 UTF-16 units
		strings.Repeat("😀", 128):   RefLong,
		string([]byte{0xff, 0xfe}): RefUTF8,
	}
	for n, want := range cases {
		if got := CheckName(n); got != want {
			t.Errorf("%q: %q, want %q", n, got, want)
		}
	}
}

func TestFolderRules(t *testing.T) {
	cases := map[string]string{
		KnownDownloads:                     "",
		`C:\`:                              "",
		`C:\Users\anna\Downloads`:          "",
		`d:\Logs\2026`:                     "",
		`\\host\share`:                     RefNetwork,
		`\\?\C:\Windows`:                   RefNetwork,
		`\\.\PhysicalDrive0`:               RefNetwork,
		`//host/share`:                     RefNetwork,
		`C:foo`:                            RefFolder,
		`C:`:                               RefFolder,
		`foo\bar`:                          RefFolder,
		`C:\a\..\Windows`:                  RefDots,
		`C:\a\.\b`:                         RefDots,
		`C:/Users`:                         RefFolder,
		`C:\a:b`:                           RefFolder,
		`C:\a\`:                            RefFolder,
		`C:\a\\b`:                          RefEmpty,
		`C:\a\CON`:                         RefReserved,
		`C:\a\b` + "\u202e":                RefInvisible,
		`C:\` + strings.Repeat("a\\", 600): RefFolderLen,
		"known:startup":                    RefFolder,
	}
	for f, want := range cases {
		if got := CheckFolder(f); got != want {
			t.Errorf("%q: %q, want %q", f, got, want)
		}
	}
}

func FuzzCheckName(f *testing.F) {
	for _, s := range []string{"a.txt", "CON", "x\u202ey", "a:b", "😀"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if CheckName(s) != "" {
			return
		}
		// whatever passes is something Windows writes as is
		if strings.ContainsAny(s, `<>:"/\|?*`) || strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") || reserved(s) {
			t.Fatalf("passed: %q", s)
		}
		for _, r := range s {
			if r < 0x20 || r == 0x202e || r == 0x200e || r == 0x200f || (r >= 0x2066 && r <= 0x2069) {
				t.Fatalf("passed with %U: %q", r, s)
			}
		}
	})
}

func FuzzParseTransfer(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good := Transfer{Device: "pc", Link: 1, ID: 2, Dir: Up, Folder: KnownDownloads, Name: "a.txt", Size: 10, Cap: MaxCap}.Sign(priv)
	f.Add(good)
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		tr, err := ParseTransfer(pub, b)
		if err != nil {
			return
		}
		// only bytes the key signed parse; they re-sign to the same bytes
		if string(tr.Sign(priv)) != string(b) {
			t.Fatal("a parsed transfer does not re-encode to its own bytes")
		}
	})
}

// FuzzHelperAnswer: whatever a hostile helper answers, the service returns
// either the exact body within its budget or a refusal, and never panics.
func FuzzHelperAnswer(f *testing.F) {
	f.Add([]byte{TAnswer, 0, 0, 0, 5, 0, 0, 0, 0, 0}, uint16(0))
	f.Add([]byte{TAnswer, 0x80, 0, 0, 0}, uint16(3))
	f.Fuzz(func(t *testing.T, ans []byte, budget uint16) {
		s := &Service{HelperWait: 50e6, StartHelper: func() (io.ReadCloser, io.WriteCloser, func(), error) {
			r1, w1 := io.Pipe()
			r2, w2 := io.Pipe()
			go func() {
				readPipe(r1, MaxPipe)
				w2.Write(ans)
				w2.Close()
			}()
			return r2, w1, func() { r1.Close(); w2.Close() }, nil
		}}
		res, body := s.helperDoUpTo(HList, []byte{0, 0}, int(budget))
		if len(body) > int(budget) || (res != OK && body != nil) || !res.Valid() {
			t.Fatalf("%v with %d bytes over a budget of %d", res, len(body), budget)
		}
	})
}

// ---- the source rules -------------------------------------------------------

func parseFile(t *testing.T, name string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The service and ingest parse nothing a PC process wrote:
// no parsing package is imported by service.go, ingest.go or worker.go, and in
// the service the helper's answer is read only as its id, its result byte, its
// length and its body, which is returned as is.
func TestServiceAndIngestParseNothingOfTheHelper(t *testing.T) {
	banned := []string{"encoding/json", "encoding/xml", "encoding/gob", "encoding/csv", "encoding/asn1", "encoding/pem",
		"encoding/base64", "encoding/hex", "text/template", "html/template", "regexp", "strconv", "bufio",
		"unicode/utf8", "unicode/utf16", "mime", "net/http", "net/url", "go/parser"}
	for _, fn := range []string{"service.go", "ingest.go", "worker.go"} {
		f := parseFile(t, fn)
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			for _, b := range banned {
				if p == b {
					t.Errorf("%s imports %s", fn, p)
				}
			}
		}
	}
	f := parseFile(t, "service.go")
	ast.Inspect(f, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "helperDoUpTo" {
			return true
		}
		ast.Inspect(fd.Body, func(m ast.Node) bool {
			// every use of f.p must be one of: f.p (as a whole, in len or
			// Uint32), f.p[4], f.p[5:]
			ix, ok := m.(*ast.IndexExpr)
			if ok {
				if sel, ok := ix.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "p" {
					if lit, ok := ix.Index.(*ast.BasicLit); !ok || lit.Value != "4" {
						t.Errorf("the helper's answer is indexed at something other than its result byte")
					}
				}
			}
			if sl, ok := m.(*ast.SliceExpr); ok {
				if sel, ok := sl.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "p" {
					if lit, ok := sl.Low.(*ast.BasicLit); !ok || lit.Value != "5" || sl.High != nil {
						t.Errorf("the helper's answer is sliced other than [5:]")
					}
				}
			}
			if ix, ok := m.(*ast.IndexExpr); ok {
				if id, ok := ix.X.(*ast.Ident); ok && id.Name == "body" {
					t.Errorf("the helper's body is read")
				}
			}
			return true
		})
		return false
	})
}

// "A new file operation on the PC is the helper's or does not exist" (design
// rule): no file of this package but the helper's FS implementations names a
// call that creates, opens, renames or deletes a path.
func TestOnlyTheHelperTouchesFiles(t *testing.T) {
	calls := []string{"os.Create", "os.OpenFile", "os.WriteFile", "os.Remove", "os.RemoveAll", "os.Rename", "os.Mkdir",
		"os.MkdirAll", "os.Open", "CreateFile", "MoveFileEx", "DeleteFile", "SetFileInformationByHandle", "os.ReadFile"}
	files, _ := filepath.Glob("*.go")
	for _, fn := range files {
		if strings.HasSuffix(fn, "_test.go") || fn == "fs_windows.go" || fn == "act_windows.go" { // the second has its own guard (act_test.go)
			continue
		}
		b, _ := os.ReadFile(fn)
		for _, c := range calls {
			if fn == "recycle_windows.go" && c == "CreateFile" {
				continue // one, the caller's look at the shell's path (act_test.go holds it to that)
			}
			if strings.Contains(string(b), c+"(") {
				t.Errorf("%s names %s", fn, c)
			}
		}
	}
	// and the worker's package (streamer) and the service's (svcpipe) name
	// none either: their only file write is the logs and the key store
	for _, dir := range []string{"../svcpipe"} {
		gs, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, fn := range gs {
			if strings.HasSuffix(fn, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(fn)
			for _, c := range calls {
				if strings.Contains(string(b), c+"(") {
					t.Errorf("%s names %s", fn, c)
				}
			}
		}
	}
}
