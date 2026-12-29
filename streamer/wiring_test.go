// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package streamer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Source tests: two pieces of wiring that fail silently when a line is dropped.

func parseOwn(t *testing.T, name string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

// The files worker is handed Shown (no write before this session's first picture) and Held (no
// write in the hold after a secure desktop). A nil func means "always shown" and "never held" to
// the worker, so a dropped field changes nothing a test of the worker alone could see.
func TestTheFilesWorkerIsHandedShownAndHeld(t *testing.T) {
	f := parseOwn(t, "files.go")
	found := 0
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Worker" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "xfer" {
			return true
		}
		found++
		want := map[string]bool{"Shown": false, "Held": false, "Spent": false, "ListSeq": false}
		for _, e := range lit.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if _, named := want[k.Name]; !named {
				continue
			}
			if v, isIdent := kv.Value.(*ast.Ident); isIdent && v.Name == "nil" {
				t.Errorf("files.go: xfer.Worker is made with %s: nil", k.Name)
				continue
			}
			if k.Name == "Spent" || k.Name == "ListSeq" {
				// the person's own (s.listSeq, s.filesSpent, made once with their
				// seat): a new one per connection would take a refused id again
				// (xfer/gate.go)
				if f, _ := kv.Value.(*ast.SelectorExpr); f == nil {
					continue
				}
			}
			want[k.Name] = true
		}
		for k, ok := range want {
			if !ok {
				t.Errorf("files.go: xfer.Worker is made without the session's %s: the worker then never refuses anything for it", k)
			}
		}
		return true
	})
	if found == 0 {
		t.Fatal("files.go makes no xfer.Worker: this test reads the wrong place")
	}
}

// Everything the input loop says to the server (acks, the input state, clipboard text) goes
// through its one `send`, which says nothing in a session with no input right. The outbox's writer
// (outbox.go) is the only one that calls it. In pcinput.go the
// control connection is written in exactly two places: inside `send`, which each person's half of the loop
// is made with (inLoop.add), and in sess.write itself.
func TestTheInputLoopWritesOnlyThroughSend(t *testing.T) {
	f := parseOwn(t, "pcinput.go")
	var loop *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "add" {
			loop = fd
		}
	}
	if loop == nil {
		t.Fatal("pcinput.go has no add")
	}
	var sendLit *ast.FuncLit
	ast.Inspect(loop, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name == "send" {
			if fl, ok := as.Rhs[0].(*ast.FuncLit); ok {
				sendLit = fl
			}
		}
		return true
	})
	if sendLit == nil {
		t.Fatal("add has no send func")
	}
	isWrite := func(c *ast.CallExpr) bool {
		sel, ok := c.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "write"
	}
	inSend := 0
	ast.Inspect(sendLit, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isWrite(c) {
			inSend++
		}
		return true
	})
	all := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isWrite(c) {
			all++
		}
		return true
	})
	if inSend != 1 || all != 1 {
		t.Fatalf("pcinput.go writes the control connection %d times, %d of them inside send: want exactly one, inside send", all, inSend)
	}
	said := map[string]int{}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "send" {
				t.Error("pcinput.go: the input loop calls send itself: it would wait for the network")
			}
		}
		return true
	})
	ast.Inspect(parseOwn(t, "outbox.go"), func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		sel, ok := c.Args[0].(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "TypeAck", "TypeInputState", "TypeClipText":
			if fn, ok := c.Fun.(*ast.SelectorExpr); !ok || fn.Sel.Name != "send" {
				t.Errorf("outbox.go: %s is written by something other than send", sel.Sel.Name)
			}
			said[sel.Sel.Name]++
		}
		return true
	})
	for _, k := range []string{"TypeAck", "TypeInputState", "TypeClipText"} {
		if said[k] != 1 {
			t.Errorf("outbox.go: %s is sent %d times, want once (through send)", k, said[k])
		}
	}
}
