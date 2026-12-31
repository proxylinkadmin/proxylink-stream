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
// the ONLY calls that start a process are winproc.Start (CreateProcessAsUser,
// once) and winproc.StartOwn (CreateProcess, once: the files action starting
// the one that calls the shell), os/exec lives only in enchost's non-Windows spawn, and every start
// runs our own exe (os.Executable()) with one of the fixed verbs
// worker | notice | clipboard | files | files-action | files-recycle |
// encoder-host. No other way to start a
// program may appear, and no program name may be written into the binary.

var spawnVerbs = map[string]bool{"worker": true, "notice": true, "clipboard": true, "files": true, "files-action": true, "encoder-host": true}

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
	"xfer/rules_wide.go|WindowsPowerShell":   true,
	"xfer/rules_wide.go|PowerShell":          true,
}

func TestOnlyOurExeWithFixedVerbsIsEverStarted(t *testing.T) {
	starters := map[string]bool{"CreateProcess": true, "CreateProcessW": true, "CreateProcessA": true, "CreateProcessAsUser": true,
		"CreateProcessAsUserW": true, "CreateProcessWithLogonW": true, "CreateProcessWithTokenW": true, "ShellExecute": true,
		"ShellExecuteW": true, "ShellExecuteEx": true, "ShellExecuteExW": true, "WinExec": true, "StartProcess": true,
		"ForkExec": true, "Command": true, "CommandContext": true}
	programs := []string{".exe", "cmd ", "powershell", "pwsh", "reg ", "regedit", "wscript", "cscript", "rundll32", "mshta",
		"schtasks", "msiexec", ".reg", ".ps1", ".bat", ".cmd", ".vbs"}
	var starts, winprocStarts, ownStarts, execImports []string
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
				if x.Sel.Name == "StartOwn" {
					ownStarts = append(ownStarts, sf.rel)
				}
			case *ast.CallExpr:
				if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "StartOwn" {
					if c := show(sf.fset, x); c != "winproc.StartOwn(RecycleVerb, item, mark)" {
						t.Errorf("%s: %s: StartOwn has one verb, files-recycle, and two arguments", sf.rel, c)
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
	if strings.Join(ownStarts, ",") != "xfer/recycle_windows.go" {
		t.Errorf("winproc.StartOwn is called from %v: only the files action's holder may", ownStarts)
	}
	if b, err := os.ReadFile("../xfer/act.go"); err != nil || !strings.Contains(string(b), `const RecycleVerb = "files-recycle"`) {
		t.Errorf("the second process's verb is not files-recycle (%v)", err)
	}
	if b, err := os.ReadFile("../winproc/winproc_windows.go"); err != nil || !strings.Contains(string(b), "func StartOwn(args ...string) (*Started, error) {\n\texe, err := os.Executable()") {
		t.Errorf("StartOwn does not start our own exe (%v)", err)
	}
	// exactly: CreateProcessAsUser and CreateProcess once each, in winproc; exec.Command once, in enchost's spawn
	want := map[string]int{"winproc/winproc_windows.go: windows.CreateProcessAsUser": 1, "winproc/winproc_windows.go: windows.CreateProcess": 1, "enchost/spawn.go: exec.Command": 1}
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
	// winsvc.spawnOn: the exe is os.Executable(), handed to winproc as Exe
	fs, f := parse("winsvc/platform_windows.go")
	var spawnBody string
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "spawnOn" {
			spawnBody = show(fs, fd.Body)
		}
	}
	if !strings.Contains(spawnBody, "exe, err := os.Executable()") || !strings.Contains(spawnBody, "Exe: exe") || strings.Count(spawnBody, "exe =") != 0 {
		t.Fatalf("winsvc.spawnOn does not start os.Executable(): %s", spawnBody)
	}
	// every start in winsvc: a literal verb, the worker's args, or spawnHelper's, whose callers all name one
	files := winsvcFiles(t)
	faults, helpers := startFaults(files)
	for _, f := range faults {
		t.Error(f)
	}
	sort.Strings(helpers)
	if got := strings.Join(helpers, ","); got != "clipboard,files,files-action" {
		t.Errorf("spawnHelper starts %q: the guard is looking at the wrong code", got)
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
	all := pcFiles(t)
	for _, f := range serviceFaults(all) {
		t.Error(f)
	}
	// nothing else in the module calls the enchost spawners (tests aside)
	for _, sf := range all {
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

// helperVerbs: what spawnHelper may start. The other verbs have starts of their own.
var helperVerbs = map[string]bool{"clipboard": true, "files": true, "files-action": true}

// winsvcFiles: every file of winsvc but the tests, whatever its build tags.
func winsvcFiles(t *testing.T) []srcFile {
	t.Helper()
	names, _ := filepath.Glob("../winsvc/*.go")
	var out []srcFile
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, parsed(t, "winsvc/"+filepath.Base(n), string(b)))
	}
	return out
}

func parsed(t *testing.T, rel, src string) srcFile {
	t.Helper()
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, rel, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	return srcFile{rel, f, fs}
}

// literalVerb: the first element of a []string{...} written out at the call, when it is a string literal;
// n is how many elements there are. "" for everything else: a variable, a constant's name, a call.
func literalVerb(sf srcFile, e ast.Expr) (verb string, n int) {
	cl, ok := e.(*ast.CompositeLit)
	if !ok || cl.Type == nil || show(sf.fset, cl.Type) != "[]string" || len(cl.Elts) == 0 {
		return "", 0
	}
	bl, ok := cl.Elts[0].(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", 0
	}
	verb, _ = strconv.Unquote(bl.Value)
	return verb, len(cl.Elts)
}

// handsOn: args is fd's own parameter, and the call is the one place in fd that names it, so what fd's
// caller wrote is what is started. One statement may add to it, in spawnHelper and in these very words: the number of
// the handle by which a process with the person's full rights asks what the plain ones allow (winsvc/fulltoken_windows.go).
const addsPlain = `args = append(args, "-plain", fmt.Sprint(uintptr(f.plain)))`

func handsOn(fd *ast.FuncDecl) bool {
	params, uses := 0, 0
	for _, p := range fd.Type.Params.List {
		for _, n := range p.Names {
			if n.Name == "args" {
				params++
			}
		}
	}
	added := 0
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && fd.Name.Name == "spawnHelper" && show(token.NewFileSet(), as) == addsPlain {
			added++
			return false
		}
		if id, ok := n.(*ast.Ident); ok && id.Name == "args" {
			uses++
		}
		return true
	})
	return params == 1 && uses == 1 && added <= 1
}

// starters: what starts our exe in winsvc, which argument is what it is started with, and the functions that may
// hand on their own args to it. spawnOn is the one that does it. startWorkerWith's args are the worker's, held below by
// winsvc.Run's caller; every caller of spawnHelper must write one of the helpers' verbs and nothing else.
var starters = map[string]struct {
	args int
	from map[string]bool
}{
	"spawnOn":       {3, map[string]bool{"spawn": true, "startWorkerOn": true}},
	"spawn":         {2, map[string]bool{"spawnHelper": true}},
	"startWorkerOn": {2, map[string]bool{"startWorkerWith": true}},
	"spawnHelper":   {2, nil},
}

// startFaults: every use of a starter in winsvc that is not a call with a fixed verb, and the verbs spawnHelper is
// called with.
func startFaults(files []srcFile) (faults, helpers []string) {
	for _, sf := range files {
		for _, d := range sf.f.Decls {
			fd, _ := d.(*ast.FuncDecl) // nil: a package variable's value, for one
			called := map[*ast.Ident]bool{}
			ast.Inspect(d, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name *ast.Ident
				switch f := c.Fun.(type) {
				case *ast.Ident:
					name = f
				case *ast.SelectorExpr:
					name = f.Sel
				default:
					return true
				}
				st, ok := starters[name.Name]
				if !ok {
					return true
				}
				called[name] = true
				if len(c.Args) <= st.args {
					faults = append(faults, sf.rel+": "+show(sf.fset, c)+": where are its arguments?")
					return true
				}
				verb, count := literalVerb(sf, c.Args[st.args])
				if name.Name == "spawnHelper" {
					if !helperVerbs[verb] || count != 1 {
						faults = append(faults, sf.rel+": "+show(sf.fset, c)+" starts a helper that is not one fixed verb")
					}
					helpers = append(helpers, verb)
					return true
				}
				if name.Name != "spawnOn" && spawnVerbs[verb] && verb != "worker" && verb != "encoder-host" {
					return true
				}
				if id, ok := c.Args[st.args].(*ast.Ident); ok && id.Name == "args" && fd != nil && st.from[fd.Name.Name] && handsOn(fd) {
					return true
				}
				faults = append(faults, sf.rel+": "+show(sf.fset, c)+" starts something that is not a fixed verb")
				return true
			})
			// named without being called: kept in a variable, it would be called where nobody looks
			ast.Inspect(d, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if ok && starters[id.Name].args != 0 && !called[id] && (fd == nil || id != fd.Name) {
					faults = append(faults, sf.rel+": "+id.Name+" is named without being called")
				}
				return true
			})
		}
	}
	return faults, helpers
}

// serviceFaults: winsvc.Run is named once in the PC's binary, in main.go (where its verb is looked at), and
// winsvc.RunQuick, which is for tests on a real PC, nowhere.
func serviceFaults(files []srcFile) (faults []string) {
	runs := 0
	for _, sf := range files {
		if strings.HasPrefix(sf.rel, "winsvc/") {
			continue
		}
		for _, im := range sf.f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); strings.HasSuffix(p, "/winsvc") && im.Name != nil {
				faults = append(faults, sf.rel+": winsvc is imported under another name, which this guard does not follow")
			}
		}
		ast.Inspect(sf.f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "RunQuick" {
				faults = append(faults, sf.rel+": "+show(sf.fset, sel)+": only a test program may")
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "winsvc" && sel.Sel.Name == "Run" {
				runs++
				if sf.rel != "cmd/streamer/main.go" {
					faults = append(faults, sf.rel+": winsvc.Run: only main.go may")
				}
			}
			return true
		})
	}
	if runs != 1 {
		faults = append(faults, "winsvc.Run is named "+strconv.Itoa(runs)+" times, want once")
	}
	return faults
}

// The guard itself: today's code passes, and each of these changes to it does not.
func TestS5TheGuardSeesAStartThatIsNotFixed(t *testing.T) {
	change := func(files []srcFile, rel, old, new string) []srcFile {
		t.Helper()
		b, err := os.ReadFile("../" + rel)
		if err != nil {
			t.Fatal(err)
		}
		if old != "" && !strings.Contains(string(b), old) {
			t.Fatalf("%s has no %q", rel, old)
		}
		src := strings.Replace(string(b), old, new, 1)
		if old == "" {
			src = string(b) + new
		}
		out := append([]srcFile{}, files...)
		for i := range out {
			if out[i].rel == rel {
				out[i] = parsed(t, rel, src)
				return out
			}
		}
		t.Fatalf("%s is not among the files", rel)
		return nil
	}
	const platform = "winsvc/platform_windows.go"
	const files = `p.spawnHelper(tok, job, []string{"files"}, `
	ws := winsvcFiles(t)
	if f, _ := startFaults(ws); len(f) != 0 {
		t.Errorf("today's winsvc: %v", f)
	}
	for _, c := range []struct{ what, old, new string }{
		{"a caller passes a variable", files, `p.spawnHelper(tok, job, verbs, `},
		{"a caller passes a variable as the verb", files, `p.spawnHelper(tok, job, []string{verb}, `},
		{"a caller passes a constant's name", files, `p.spawnHelper(tok, job, []string{xfer.Verb}, `},
		{"a caller builds the verb", files, `p.spawnHelper(tok, job, []string{"files" + user}, `},
		{"a caller appends", files, `p.spawnHelper(tok, job, append([]string{"files"}, more...), `},
		{"a caller adds an argument", files, `p.spawnHelper(tok, job, []string{"files", user}, `},
		{"a verb that is not ours", files, `p.spawnHelper(tok, job, []string{"shell"}, `},
		{"a verb that is no helper's", files, `p.spawnHelper(tok, job, []string{"worker"}, `},
		{"no verb", files, `p.spawnHelper(tok, job, []string{}, `},
		{"spawnHelper changes what it was given", "	sp, err := spawn(tok, job, args, stdin, stdout, extra,", "	args = other()\n	sp, err := spawn(tok, job, args, stdin, stdout, extra,"},
		{"spawnHelper adds something else", addsPlain, `args = append(args, "-plain", other)`},
		{"spawnHelper adds it twice", addsPlain, addsPlain + "\n" + addsPlain},
		{"spawnHelper starts something else", "spawn(tok, job, args, stdin, stdout, extra,", "spawn(tok, job, other, stdin, stdout, extra,"},
		{"a new function hands its args on", "", "\nfunc (p *platform) spawnMore(args []string) { spawn(0, 0, args, 0, 0, nil, nil, true, p.logf) }\n"},
		{"a new caller in a function of its own", "", "\nfunc (p *platform) more(v string) { p.spawnHelper(0, 0, []string{v}, 0, 0, nil) }\n"},
		{"spawnHelper kept in a variable", "", "\nfunc (p *platform) more(v string) { f := p.spawnHelper; f(0, 0, []string{v}, 0, 0, nil) }\n"},
		{"spawnHelper kept in a package variable", "", "\nvar more = (*platform).spawnHelper\n"},
		{"spawn kept in a package variable", "", "\nvar more = spawn\n"},
		{"spawnOn kept in a package variable", "", "\nvar more = spawnOn\n"},
		{"startWorkerOn kept in a package variable", "", "\nvar more = startWorkerOn\n"},
		{"spawn starts something else", "return spawnOn(`winsta0\\default`, tok, job, args,", "return spawnOn(`winsta0\\default`, tok, job, other,"},
		{"spawnOn with a verb of its own", "", "\nfunc (p *platform) more() { spawnOn(``, 0, 0, []string{\"notice\"}, 0, 0, nil, nil, true, p.logf) }\n"},
		{"a new function hands its args to spawnOn", "", "\nfunc (p *platform) more(args []string) { spawnOn(``, 0, 0, args, 0, 0, nil, nil, true, p.logf) }\n"},
		{"another desktop's worker with a variable", "", "\nfunc (p *platform) more(args []string) { startWorkerOn(``, 1, args, nil, p.logf) }\n"},
		{"another desktop's worker with a verb that is not ours", "", "\nfunc (p *platform) more() { startWorkerOn(``, 1, []string{\"shell\"}, nil, p.logf) }\n"},
	} {
		if f, _ := startFaults(change(ws, platform, c.old, c.new)); len(f) == 0 {
			t.Errorf("%s: the guard does not see it", c.what)
		}
	}

	const run = `winsvc.Run([]string{"worker"}, `
	pc := pcFiles(t)
	if f := serviceFaults(pc); len(f) != 0 {
		t.Errorf("today's PC binary: %v", f)
	}
	for _, c := range []struct{ what, old, new string }{
		{"main.go runs the test service", run, `winsvc.RunQuick([]string{"worker"}, `},
		{"main.go names the test service beside it", "", "\nvar quick = winsvc.RunQuick\n"},
		{"main.go runs the service twice", "", "\nvar again = winsvc.Run\n"},
		{"winsvc under another name", `"github.com/proxylinkadmin/proxylink-stream/winsvc"`, `ws "github.com/proxylinkadmin/proxylink-stream/winsvc"`},
	} {
		if f := serviceFaults(change(pc, "cmd/streamer/main.go", c.old, c.new)); len(f) == 0 {
			t.Errorf("%s: the guard does not see it", c.what)
		}
	}
}
