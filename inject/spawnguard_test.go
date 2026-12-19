// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package inject

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The registry grep (TestNoRegistryWriteAnywhere) cannot see a
// registry write done by a CHILD process (reg.exe, PowerShell, a .reg
// import). So: in every package the PC binary is built from (both builds),
// the ONLY call that starts a process is winproc.Start (CreateProcessAsUser,
// once), os/exec lives only in enchost's non-Windows spawn, and every start
// runs our own exe (os.Executable()) with one of the fixed verbs
// worker | notice | clipboard | files | encoder-host. No other way to start a
// program may appear, and no program name may be written into the binary.

var spawnVerbs = map[string]bool{"worker": true, "notice": true, "clipboard": true, "files": true, "encoder-host": true}

// pcPackages: the module's package folders cmd/streamer is built from, for
// Windows, with and without the input tag.
func pcPackages(t *testing.T) []string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tags := range []string{"", "input"} {
		cmd := exec.Command("go", "list", "-deps", "-tags", tags, "-f", "{{if not .Standard}}{{.Dir}}{{end}}", "./cmd/streamer")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list: %v", err)
		}
		for _, d := range strings.Fields(string(out)) {
			if strings.HasPrefix(d, root+string(filepath.Separator)) {
				seen[d] = true
			}
		}
	}
	var dirs []string
	for d := range seen {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	if len(dirs) < 15 || !seen[filepath.Join(root, "winsvc")] || !seen[filepath.Join(root, "winproc")] {
		t.Fatalf("the PC binary's packages look wrong: %v", dirs)
	}
	return dirs
}

type srcFile struct {
	rel  string // relative to the module, slashes
	f    *ast.File
	fset *token.FileSet
}

func pcFiles(t *testing.T) []srcFile {
	t.Helper()
	root, _ := filepath.Abs("..")
	var out []srcFile
	for _, d := range pcPackages(t) {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			fs := token.NewFileSet()
			f, err := parser.ParseFile(fs, filepath.Join(d, n), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			rel, _ := filepath.Rel(root, filepath.Join(d, n))
			out = append(out, srcFile{filepath.ToSlash(rel), f, fs})
		}
	}
	return out
}

func show(fs *token.FileSet, n ast.Node) string {
	var b strings.Builder
	_ = printer.Fprint(&b, fs, n)
	return b.String()
}

// refusedFolderWords: the exact string literals, by
// file, that name PowerShell's profile and module FOLDERS below Documents,
// which the upload rule refuses. They name no program and start nothing; the
// list is exact (file and literal), so a new mention anywhere still fails.
var refusedFolderWords = map[string]bool{
	"xfer/names.go|WindowsPowerShell":        true,
	"xfer/names.go|PowerShell":               true,
	"xfer/names.go|upload_powershell_folder": true,
	"xfer/helper.go|WindowsPowerShell":       true,
	"xfer/helper.go|PowerShell":              true,
}

func TestOnlyOurExeWithFixedVerbsIsEverStarted(t *testing.T) {
	starters := map[string]bool{"CreateProcess": true, "CreateProcessW": true, "CreateProcessA": true, "CreateProcessAsUser": true,
		"CreateProcessAsUserW": true, "CreateProcessWithLogonW": true, "CreateProcessWithTokenW": true, "ShellExecute": true,
		"ShellExecuteW": true, "ShellExecuteEx": true, "ShellExecuteExW": true, "WinExec": true, "StartProcess": true,
		"ForkExec": true, "Command": true, "CommandContext": true}
	programs := []string{".exe", "cmd ", "powershell", "pwsh", "reg ", "regedit", "wscript", "cscript", "rundll32", "mshta",
		"schtasks", "msiexec", ".reg", ".ps1", ".bat", ".cmd", ".vbs"}
	var starts, winprocStarts, execImports []string
	for _, sf := range pcFiles(t) {
		for _, im := range sf.f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); p == "os/exec" {
				execImports = append(execImports, sf.rel)
			}
		}
		ast.Inspect(sf.f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if starters[x.Sel.Name] {
					starts = append(starts, sf.rel+": "+show(sf.fset, x))
				}
				if x.Sel.Name == "Start" {
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "winproc" {
						winprocStarts = append(winprocStarts, sf.rel)
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					v, _ := strconv.Unquote(x.Value)
					if refusedFolderWords[sf.rel+"|"+v] {
						break // a folder the rule REFUSES uploads into, never a program started
					}
					lv := strings.ToLower(v)
					rest := strings.ReplaceAll(lv, "streamer.exe", "") // our own exe's name, in words and paths
					for _, p := range programs {
						if strings.Contains(rest, p) {
							t.Errorf("%s: the string %q names a program or script (%q): the PC binary starts only itself", sf.rel, v, p)
						}
					}
					for _, w := range []string{"createprocess", "shellexecute", "winexec"} {
						if strings.Contains(lv, w) && !strings.HasPrefix(lv, "createprocessasuser:") {
							t.Errorf("%s: the string %q names a process API (a lazy DLL proc?)", sf.rel, v)
						}
					}
				}
			}
			return true
		})
	}
	// exactly: CreateProcessAsUser once, in winproc; exec.Command once, in enchost's spawn
	want := map[string]int{"winproc/winproc_windows.go: windows.CreateProcessAsUser": 1, "enchost/spawn.go: exec.Command": 1}
	got := map[string]int{}
	for _, s := range starts {
		got[s]++
	}
	for k, v := range got {
		if want[k] != v {
			t.Errorf("a way to start a process: %s (%d times); only winproc.Start may (and enchost's non-Windows ExecSpawn)", k, v)
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("expected %s %d time(s), found %d: the guard is looking at the wrong code", k, v, got[k])
		}
	}
	sort.Strings(execImports)
	if strings.Join(execImports, ",") != "enchost/exec_other.go,enchost/exec_windows.go,enchost/spawn.go" {
		t.Errorf("os/exec is imported by %v: only enchost's spawn may", execImports)
	}
	sort.Strings(winprocStarts)
	if strings.Join(winprocStarts, ",") != "enchost/spawn_windows.go,winsvc/platform_windows.go" {
		t.Errorf("winproc.Start is called from %v: only winsvc.spawn and enchost.hostStart may", winprocStarts)
	}
}

func TestEveryStartIsOurExeWithAFixedVerb(t *testing.T) {
	root, _ := filepath.Abs("..")
	parse := func(rel string) (*token.FileSet, *ast.File) {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, filepath.Join(root, rel), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fs, f
	}
	// winsvc.spawn: the exe is os.Executable(), handed to winproc as Exe
	fs, f := parse("winsvc/platform_windows.go")
	var spawnBody string
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "spawn" {
			spawnBody = show(fs, fd.Body)
		}
	}
	if !strings.Contains(spawnBody, "exe, err := os.Executable()") || !strings.Contains(spawnBody, "Exe: exe") || strings.Count(spawnBody, "exe =") != 0 {
		t.Fatalf("winsvc.spawn does not start os.Executable(): %s", spawnBody)
	}
	// every call of spawn: a literal verb, or the worker's args
	ws, _ := filepath.Glob(filepath.Join(root, "winsvc", "*.go"))
	for _, w := range ws {
		if strings.HasSuffix(w, "_test.go") {
			continue
		}
		rel := "winsvc/" + filepath.Base(w)
		fs, f := parse(rel)
		ast.Inspect(f, func(n ast.Node) bool {
			fd, ok := n.(*ast.FuncDecl)
			if !ok {
				return true
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "spawn" {
					a := c.Args[2]
					if cl, ok := a.(*ast.CompositeLit); ok && len(cl.Elts) > 0 {
						if bl, ok := cl.Elts[0].(*ast.BasicLit); ok {
							v, _ := strconv.Unquote(bl.Value)
							if spawnVerbs[v] && v != "worker" && v != "encoder-host" {
								return true
							}
						}
					}
					if id, ok := a.(*ast.Ident); ok && id.Name == "args" && fd.Name.Name == "startWorkerWith" {
						return true
					}
					t.Errorf("%s: %s starts something that is not a fixed verb", rel, show(fs, c))
				}
				return true
			})
			return false
		})
	}
	// the worker's args come from winsvc.Run, which only main.go calls, with "worker"
	fs, f = parse("cmd/streamer/main.go")
	runs, hosts := 0, 0
	ast.Inspect(f, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		body := show(fs, fd.Body)
		ast.Inspect(fd, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, _ := sel.X.(*ast.Ident)
			if pkg == nil {
				return true
			}
			switch pkg.Name + "." + sel.Sel.Name {
			case "winsvc.Run":
				runs++
				if show(fs, c.Args[0]) != `[]string{"worker"}` {
					t.Errorf("winsvc.Run(%s): the worker verb is fixed", show(fs, c.Args[0]))
				}
			case "enchost.HostSpawn", "enchost.ExecSpawn":
				hosts++
				cl, ok := c.Args[1].(*ast.CompositeLit)
				if !ok || len(cl.Elts) == 0 || show(fs, cl.Elts[0]) != `"encoder-host"` {
					t.Errorf("%s: the encoder host's verb is not the literal encoder-host", show(fs, c))
				}
				if show(fs, c.Args[0]) != "exe" || !strings.Contains(body, "exe, err := os.Executable()") || strings.Contains(body, "exe = ") {
					t.Errorf("%s: the encoder host is not our own exe", show(fs, c))
				}
			}
			return true
		})
		return false
	})
	if runs != 1 || hosts != 1 {
		t.Errorf("main.go: %d winsvc.Run and %d encoder host spawns, want 1 and 1", runs, hosts)
	}
	// nothing else in the module calls the enchost spawners (tests aside)
	for _, sf := range pcFiles(t) {
		if sf.rel == "cmd/streamer/main.go" || strings.HasPrefix(sf.rel, "enchost/") {
			continue
		}
		ast.Inspect(sf.f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HostSpawn" || sel.Sel.Name == "ExecSpawn") {
				t.Errorf("%s: %s", sf.rel, show(sf.fset, sel))
			}
			return true
		})
	}
}
