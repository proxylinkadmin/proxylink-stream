// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// A fault once: one job for the service's whole life. "All processes within a job must run
// within the same session as the job", so the first worker's session was the only one Windows ever took,
// and no worker followed the console. Only Windows can show the refusal; this holds the
// code to its cure: every worker's job is made by the start of that worker, is the one it is started in,
// and is kept nowhere but in that worker.
func TestEveryWorkerGetsAJobOfItsOwn(t *testing.T) {
	jobMakers := map[string]bool{"killOnCloseJob": true, "KillOnCloseJob": true, "KillOnCloseJobOf": true, "CreateJobObject": true}
	// who may make a job: one per process it starts, each a local variable of that call
	mayMake := map[string]bool{"startWorkerWith": true, "killOnCloseJob": true, "startNotice": true, "StartHelper": true,
		"StartFilesHelper": true, "StartFilesActor": true, "notice": true}
	// struct fields named after a job or holding one: the worker's own and its notice's
	mayHold := map[string]bool{"worker.job": true, "noticeWindow.job": true}

	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	made, started, fresh, sets := 0, 0, 0, 0
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			where := "a package variable"
			if fd, ok := d.(*ast.FuncDecl); ok {
				where = fd.Name.Name
				if where == "startWorkerWith" {
					// made on every start: a plain statement of the function itself, and never set to another
					for _, st := range fd.Body.List {
						if as, ok := st.(*ast.AssignStmt); ok && as.Tok == token.DEFINE {
							id, _ := as.Lhs[0].(*ast.Ident)
							call, _ := as.Rhs[0].(*ast.CallExpr)
							if id != nil && id.Name == "job" && call != nil {
								if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "killOnCloseJob" {
									fresh++
								}
							}
						}
					}
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						if as, ok := n.(*ast.AssignStmt); ok {
							for _, l := range as.Lhs {
								if id, ok := l.(*ast.Ident); ok && id.Name == "job" {
									sets++
								}
							}
						}
						return true
					})
					for _, p := range fd.Type.Params.List {
						for _, n := range p.Names {
							if strings.Contains(strings.ToLower(n.Name), "job") {
								t.Errorf("startWorkerWith is given a job (%s): it must make its own", n.Name)
							}
						}
					}
				}
			}
			ast.Inspect(d, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.TypeSpec:
					if st, ok := x.Type.(*ast.StructType); ok {
						for _, fl := range st.Fields.List {
							for _, n := range fl.Names {
								if strings.Contains(strings.ToLower(n.Name), "job") && !mayHold[x.Name.Name+"."+n.Name] {
									t.Errorf("%s: %s.%s holds a job longer than one worker", e.Name(), x.Name.Name, n.Name)
								}
							}
						}
					}
				case *ast.ValueSpec:
					for _, n := range x.Names {
						if where == "a package variable" && strings.Contains(strings.ToLower(n.Name), "job") {
							t.Errorf("%s: the package variable %s", e.Name(), n.Name)
						}
					}
				case *ast.CallExpr:
					name := ""
					switch fn := x.Fun.(type) {
					case *ast.Ident:
						name = fn.Name
					case *ast.SelectorExpr:
						name = fn.Sel.Name
					}
					if jobMakers[name] {
						if !mayMake[where] {
							t.Errorf("%s: a job is made in %s", e.Name(), where)
						}
						if where == "startWorkerWith" {
							made++
						}
					}
					if name == "spawn" && where == "startWorkerWith" {
						if id, ok := x.Args[1].(*ast.Ident); ok && id.Name == "job" && made == 1 {
							started++
						}
					}
				}
				return true
			})
		}
	}
	if made != 1 || started != 1 || fresh != 1 || sets != 1 {
		t.Errorf("startWorkerWith makes %d jobs (%d on every start, set %d times) and starts %d workers in one, want 1 of each", made, fresh, sets, started)
	}
}
