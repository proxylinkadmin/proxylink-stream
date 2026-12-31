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
		tagged := strings.Contains(head, "\n//go:build windows && input\n") || strings.Contains(head, "\n//go:build windows && input && support\n")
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
	if got := strings.Join(files(), ","); got != "doc.go,none.go" {
		t.Fatalf("view-only build compiles %s", got)
	}
	if got := strings.Join(files("input"), ","); got != "clip_windows.go,doc.go,inject_windows.go,letgo_windows.go,sas_windows.go" {
		t.Fatalf("input build compiles %s", got)
	}
	if got := strings.Join(files("support", "input"), ","); got != "clip_windows.go,clipmarked_windows.go,doc.go,inject_windows.go,letgo_windows.go,sas_windows.go" {
		t.Fatalf("support build compiles %s", got)
	}
}

// supportUndo: the one exception in a program we ship, and only in the support program. The owner's rule is that
// nothing of a killed support tool stays on the PC, and that tool may have made the policy and two notes. This
// file sets nothing. It removes the policy's value, when the tool's note says the tool made it and it still is
// the tool's 1, the tool's own two keys, Windows' profile of the network whose name is the tool's tunnel's, and what
// Windows keeps of that tunnel's adapter when it is no device any more.
const supportUndo = "../supportsvc/wireguard_windows.go"

func supportUndoOnly(src, names string, writes *regexp.Regexp) bool {
	found := writes.FindAllString(src, -1)
	sort.Strings(found)
	return strings.Join(found, " ") == ".DeleteValue( .DeleteValue( .SetDWord"+"Value( registry.DeleteKey registry.SET_"+"VALUE registry.SET_"+"VALUE" &&
		// What the names stand for: another key or value behind one of them would be another program.
		strings.Contains(src, "\tsasKey     = `SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System`\n") &&
		strings.Contains(src, "\tsasValue   = \"Software"+"SASGeneration\"\n") &&
		strings.Contains(src, "\tnetworksKey = `SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList`\n") &&
		strings.Contains(src, "\tadaptersKey = `SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}`\n") &&
		strings.Contains(src, "\tdevicesKey  = `SYSTEM\\CurrentControlSet\\Enum\\`\n") && strings.Contains(src, "\taddressKeys = `SYSTEM\\CurrentControlSet\\Services\\`\n") &&
		strings.Contains(src, "\tdead, alone := deadAdapters(all)\n\tif alone {\n\t\tif err := dropCount()") && strings.Count(src, "dropCount()") == 2 && strings.Contains(src, "for _, id := range dead {\n") &&
		strings.Contains(names, "case !strings.EqualFold(a.device, `SWD\\WireGuard\\`+a.id):") && strings.Contains(names, "case a.name != tunnelName || a.present || !guidRE.MatchString(a.id):") &&
		strings.Contains(src, "\tadapterKind = \"WireGuard Tunnel\"\n") && strings.Contains(src, "openKey(adaptersKey+`\\Descriptions`, registry.SET_"+"VALUE|") && strings.Contains(src, "k.DeleteValue"+"(adapterKind)") &&
		strings.Contains(src, "openKey(devicesKey+a.device, registry.QUERY_VALUE|registry.WOW64_64KEY)\n\t\tif err != nil {\n\t\t\treturn false, err\n\t\t}\n\t\tif k != nil {\n\t\t\tk.Close()\n\t\t\ta.present = true\n\t\t}\n\t\tall = append(all, a)\n") &&
		strings.Contains(src, "if a.name, err = textOf(adaptersKey+`\\`+id+`\\Connection`, \"Name\"); err != nil {\n\t\t\treturn false, err\n") && strings.Contains(src, "if a.device, err = textOf(adaptersKey+`\\`+id+`\\Connection`, \"PnPInstanceId\"); err != nil {\n\t\t\treturn false, err\n") &&
		strings.Contains(src, "range []string{\n\t\t\taddressKeys + `Tcpip\\Parameters\\Interfaces\\` + id, addressKeys + `Tcpip6\\Parameters\\Interfaces\\` + id,\n\t\t\taddressKeys + `Tcpip\\Parameters\\Adapters\\` + id, addressKeys + `NetBT\\Parameters\\Interfaces\\Tcpip_` + id,\n\t\t\tadaptersKey + `\\` + id + `\\Connection`, adaptersKey + `\\` + id,\n\t\t} {\n\t\t\tif err := dropKey(gone)") &&
		strings.Contains(names, "\ttunnelName    = \"plsupport\"\n") &&
		strings.Contains(src, "sasNoteKey = `SOFTWARE\\ProxyLinkSupportSession`\n") && strings.Contains(src, "wgNoteKey   = `SOFTWARE\\ProxyLinkSupport`\n") &&
		strings.Count(src, "dropKey(") == 6 &&
		strings.Contains(src, "if name != tunnelName {\n\t\t\tcontinue\n") && strings.Count(src, "dropKey(profile)") == 1 && // profile: a key below networksKey
		strings.Contains(src, "profile := networksKey + `\\Profiles\\` + id\n") && strings.Contains(src, "sign := networksKey + kind + `\\` + s\n") &&
		strings.Contains(src, "strings.EqualFold(of, id) {\n\t\t\t\t\terr = dropKey(sign)") && strings.Count(src, "return dropKey(sasNoteKey)") == 1 && strings.Count(src, "return dropKey(wgNoteKey)") == 1 &&
		strings.Contains(src, "\tnumber := wasErr == nil && (was == 0 || was == 2)\n\tif ours || number {\n\t\ts, err := openKey(sasKey, registry.QUERY_VALUE|registry.SET_"+"VALUE|") &&
		strings.Contains(src, "case err == nil && number && v == was|1:\n\t\t\t\tif err := s.SetDWord"+"Value(sasValue, uint32(was))") &&
		strings.Contains(src, "was, _, wasErr := k.GetIntegerValue(sasWas)\n") && strings.Contains(src, "\tsasWas     = \"CtrlAltDelWas\"") &&
		strings.Contains(src, "case err == nil && !number && v == 1:\n\t\t\t\tif err := s.DeleteValue"+"(sasValue)")
}

// line is the first line of it.
func line(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }

var registryWrites = regexp.MustCompile(`RegSetValue|RegCreateKey|RegDeleteValue|RegDeleteKey|registry\.CreateKey|registry\.DeleteKey|\.Set(DWord|QWord|String|ExpandString|Strings|Binary)Value\(|\.DeleteValue\(|registry\.SET_VALUE|registry\.ALL_ACCESS|registry\.WRITE|KEY_SET_VALUE|KEY_ALL_ACCESS|KEY_WRITE`)

// The programs of a managed PC do not contain that file: only the support program is built with the package.
func TestOnlyTheSupportProgramUndoes(t *testing.T) {
	for _, f := range goFiles(t) {
		b, _ := os.ReadFile(f)
		src := string(b)
		if !strings.Contains(src, "\"github.com/proxylinkadmin/proxylink-stream/support"+"svc\"") {
			continue
		}
		if _, first, _ := strings.Cut(src, "\n//go:build "); first == "" || !strings.Contains(line(first), "support") || strings.Contains(line(first), "!support") || strings.Contains(line(first), "||") {
			t.Errorf("%s uses the support service without being held to the support build", f)
		}
	}
}

// The exception is held to its names: each of these changes would delete something of Windows' or of somebody else's.
func TestTheExceptionIsHeldToItsNames(t *testing.T) {
	b, _ := os.ReadFile(supportUndo)
	n, _ := os.ReadFile("../supportsvc/leftovers.go")
	m, _ := os.ReadFile("../supportsvc/wireguard.go")
	src, names := string(b), string(n)+string(m)
	if !supportUndoOnly(src, names, registryWrites) {
		t.Fatal("the file as it is")
	}
	for _, c := range [][2]string{
		{`"Software` + `SASGeneration"`, `"EnableLUA"`},
		{`CurrentVersion\Policies\System`, `CurrentVersion\Policies\Explorer`},
		{`CurrentVersion\NetworkList`, `CurrentVersion`},
		{`SOFTWARE\ProxyLinkSupportSession`, `SOFTWARE\ProxyLink`},
		{`Control\Network\{4D36E972`, `Control\Network\{4D36E973`},
		{`if alone {`, `if true {`},
		{`uint32(was))`, `uint32(3))`},
		{`v == was|1`, `v != was`},
		{`(was == 0 || was == 2)`, `true`},
		{`"WireGuard Tunnel"`, `"Microsoft Hyper-V Network Adapter"`},
		{`Tcpip\Parameters\Interfaces\` + "` + id", `Tcpip\Parameters` + "`"},
		{`devicesKey+a.device`, `devicesKey+a.name`},
		{`a.present = true`, `a.present = false`},
		{`"PnPInstanceId"`, `"Name"`},
	} {
		if changed := strings.Replace(src, c[0], c[1], 1); changed == src || supportUndoOnly(changed, names, registryWrites) {
			t.Errorf("%s instead of %s is taken", c[1], c[0])
		}
	}
	if changed := strings.Replace(names, `= "plsupport"`, `= "office"`, 1); changed == names || supportUndoOnly(src, changed, registryWrites) {
		t.Error("another tunnel's name is taken")
	}
	for _, c := range [][2]string{{` || a.present`, ``}, {`a.name != tunnelName || `, ``}, {`SWD\WireGuard\`, `SWD\`}} {
		if changed := strings.Replace(names, c[0], c[1], 1); changed == names || supportUndoOnly(src, changed, registryWrites) {
			t.Errorf("the rule about adapters without %s is taken", c[0])
		}
	}
}

// Nothing of ours ever WRITES the SoftwareSASGeneration policy, or any
// registry value. The one file that names the policy opens its key for
// QUERY_VALUE and reads one integer
// (and supportUndo, above, takes back what the support tool made).
func TestNoRegistryWriteAnywhere(t *testing.T) {
	writes := registryWrites
	policy := "Software" + "SASGeneration"
	self, _ := filepath.Abs("builds_test.go")
	for _, f := range goFiles(t) {
		if abs, _ := filepath.Abs(f); abs == self {
			continue
		}
		b, _ := os.ReadFile(f)
		src := string(b)
		if filepath.ToSlash(f) == supportUndo {
			names, _ := os.ReadFile("../supportsvc/leftovers.go")
			rule, _ := os.ReadFile("../supportsvc/wireguard.go")
			if !supportUndoOnly(src, string(names)+string(rule), writes) {
				t.Errorf("%s does more than take back what the support tool made", f)
			}
			continue
		}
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

// What a technician pastes on a stranger's PC carries Windows' three marks against the clipboard's history and
// its copy in the cloud, before the text itself. A managed PC's put has none. That Windows heeds them, only
// Windows can show.
func TestTheSupportPutMarksItsText(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	marked, plain := read("clipmarked_windows.go"), read("clip_windows.go")
	if !strings.Contains(marked, `[]string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"}`) {
		t.Error("the support put does not carry the three marks")
	}
	// Everything is allocated first, the text last; then open, empty (and look at what it said), set; and empty
	// again when one is refused.
	at := 0
	for _, step := range []string{"range clipMarks", "global([]uint16{0})", "global(units)", "block{cfUnicodeText, h})", ":= open()",
		"if r, _, e := procEmptyClipboard.Call(); r == 0 {", "procSetClipboardData.Call(blocks[0].format, blocks[0].h); r == 0 {\n\t\t\tprocEmptyClipboard.Call()\n\t\t\treturn "} {
		i := strings.Index(marked[at:], step)
		if i < 0 {
			t.Fatalf("the support put: no %q, or not in its place", step)
		}
		at += i + len(step)
	}
	if strings.Contains(plain, "clipMarks") || strings.Contains(plain, "ClipPutMarked") {
		t.Error("the managed put is not the plain one")
	}
	main := read("../cmd/streamer/support.go")
	if !strings.Contains(main, "inject.ClipPutMarked, func()") || strings.Contains(main, "inject.ClipPut,") {
		t.Error("the support program's helper does not use the marked put")
	}
}
