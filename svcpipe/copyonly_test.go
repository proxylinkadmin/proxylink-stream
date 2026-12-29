// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The parser of bytes a USER's process wrote runs in
// an unrestricted LocalSystem process. So (a) the service side stays a
// length-prefixed frame, a fixed header and raw units: no package that
// parses text or structure is imported by svcpipe or winsvc, ever; and (d)
// nothing under svcpipe or winsvc acts on the helper's bytes beyond the frame
// header, the id, the result byte and a length: the body is COPIED to the
// worker, never read.

// forbidden: packages that turn bytes into structure or text decisions.
var forbidden = []string{"encoding/json", "encoding/xml", "encoding/gob", "encoding/csv", "encoding/asn1", "encoding/pem",
	"encoding/base64", "encoding/hex", "text/template", "html/template", "regexp", "strconv", "text/scanner",
	"unicode/utf16", "unicode/utf8", "bufio", "fmt/scan", "go/parser", "mime", "net/http", "net/url"}

func parseDir(t *testing.T, dir string) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fs := token.NewFileSet()
	files := map[string]*ast.File{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fs, filepath.Join(dir, n), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Join(dir, n)] = f
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return fs, files
}

func TestNoParserOnTheServiceSide(t *testing.T) {
	for _, dir := range []string{".", "../winsvc"} {
		_, files := parseDir(t, dir)
		for name, f := range files {
			for _, im := range f.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				for _, bad := range forbidden {
					if p == bad {
						t.Errorf("%s imports %s: the service side parses no text or structure ", name, p)
					}
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel != nil {
					switch sel.Sel.Name {
					case "Sscan", "Sscanf", "Sscanln", "Fscan", "Fscanf", "Fscanln", "Unmarshal":
						t.Errorf("%s calls %s ", name, sel.Sel.Name)
					}
				}
				return true
			})
		}
	}
}

func src(fs *token.FileSet, n ast.Node) string {
	var b strings.Builder
	_ = printer.Fprint(&b, fs, n)
	return b.String()
}

func funcNamed(files map[string]*ast.File, name string) *ast.FuncDecl {
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == name {
				return fd
			}
		}
	}
	return nil
}

// usesOf: every expression in fn that mentions the identifier id, as the
// smallest enclosing expression of the allowed shapes' size (its parent).
func checkUses(t *testing.T, fs *token.FileSet, fn *ast.FuncDecl, id string, allowed map[string]bool) {
	t.Helper()
	var stack []ast.Node
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		stack = append(stack, n)
		if x, ok := n.(*ast.Ident); ok && x.Name == id && len(stack) >= 2 {
			p := stack[len(stack)-2]
			// the use is the parent expression unless the parent is a
			// statement (an assignment or a return of the bare name)
			use := src(fs, p)
			switch p.(type) {
			case *ast.AssignStmt, *ast.ReturnStmt, *ast.CompositeLit:
				use = id
				if _, ok := p.(*ast.ReturnStmt); ok {
					use = "return " + id
				}
				if _, ok := p.(*ast.AssignStmt); ok {
					use = "assign " + id
				}
				if _, ok := p.(*ast.CompositeLit); ok {
					use = "literal " + id
				}
			}
			if !allowed[use] {
				t.Errorf("%s: %q is used as %q: the helper's bytes may only be copied ", fn.Name.Name, id, use)
			}
		}
		return true
	})
}

func TestTheHelpersBytesAreOnlyCopied(t *testing.T) {
	fs, files := parseDir(t, ".")
	// helperDo: of the frame only its type, length, id and result byte are
	// read; the body is measured and returned, nothing else.
	hd := funcNamed(files, "helperDo")
	if hd == nil {
		t.Fatal("no helperDo")
	}
	checkUses(t, fs, hd, "body", map[string]bool{"assign body": true, "len(body)": true, "return body": true})
	checkUses(t, fs, hd, "f", map[string]bool{"f.typ": true, "f.p": true, "assign f": true})
	var pUses []string
	ast.Inspect(hd.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "f" && sel.Sel.Name == "p" {
				pUses = append(pUses, "")
			}
		}
		return true
	})
	// every f.p, by its source context
	text := src(fs, hd.Body)
	allowedP := []string{"len(f.p)", "binary.BigEndian.Uint32(f.p)", "f.p[4]", "f.p[5:]"}
	n := 0
	for _, a := range allowedP {
		n += strings.Count(text, a)
	}
	if n != len(pUses) {
		t.Errorf("helperDo reads the helper's frame %d times, %d of them in the allowed shapes %v", len(pUses), n, allowedP)
	}
	// ensureHelper: a read frame only goes into the channel, unread
	eh := funcNamed(files, "ensureHelper")
	checkUses(t, fs, eh, "p", map[string]bool{"assign p": true, "literal p": true})
	// every call of helperDo is returned as it is, or its body dropped
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch st := n.(type) {
			case *ast.ReturnStmt:
				return false // a bare `return s.helperDo(...)` passes the body on unread
			case *ast.AssignStmt:
				for _, r := range st.Rhs {
					if c, ok := r.(*ast.CallExpr); ok && isCall(c, "helperDo") {
						if len(st.Lhs) != 2 || src(fs, st.Lhs[1]) != "_" {
							t.Errorf("%s: %s keeps the helper's body", name, src(fs, st))
						}
					}
				}
				return false
			case *ast.CallExpr:
				if isCall(st, "helperDo") {
					t.Errorf("%s: helperDo called outside a return or an assignment that drops its body", name)
				}
			}
			return true
		})
	}
	// a support session's get: passed on as it came, or not at all
	checkUses(t, fs, funcNamed(files, "stillOpen"), "body", map[string]bool{"return body": true})
	// Serve: the answer's payload is appended to the frame and nothing else
	sv := funcNamed(files, "Serve")
	checkUses(t, fs, sv, "out", map[string]bool{"assign out": true, "append(append(append([]byte{}, p[:4]...), byte(res)), out...)": true})

	// winsvc: the helper's stdout is handed to svcpipe, never read there
	// (copyFile is the install step copying OUR exe into Program Files: no
	// helper is involved.)
	wfs, wfiles := parseDir(t, "../winsvc")
	for name, f := range wfiles {
		ast.Inspect(f, func(n ast.Node) bool {
			if fd, ok := n.(*ast.FuncDecl); ok && fd.Name.Name == "copyFile" {
				return false
			}
			if c, ok := n.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Read", "ReadFrame", "ReadAll", "ReadFull", "ReadFile", "ReadAt", "Copy", "CopyN":
						t.Errorf("%s: %s reads a stream in winsvc ", name, src(wfs, c))
					}
				}
			}
			return true
		})
	}
	sh := funcNamed(wfiles, "StartHelper")
	if sh == nil {
		t.Fatal("no winsvc StartHelper")
	}
	checkUses(t, wfs, sh, "r", map[string]bool{"assign r": true, "return r": true})
}

func isCall(c *ast.CallExpr, name string) bool {
	switch f := c.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name == name
	case *ast.Ident:
		return f.Name == name
	}
	return false
}
