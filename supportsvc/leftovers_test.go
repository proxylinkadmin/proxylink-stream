// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLeft is the PC of a tool that was killed at "Ready", after it had installed WireGuard.
type fakeLeft struct {
	mu       sync.Mutex
	files    map[string]bool
	did      []string // in order
	said     string   // to Windows' debug output
	restart  []string
	sas      error          // the setting for Ctrl+Alt+Del does not go
	sasGone  bool           //
	tunnel   int            // so many questions until it is gone
	taken    bool           // the tunnel with that name is somebody else's
	whose    error          // Windows does not say whose the tunnel is
	keepName error          // Windows does not give the own file another name
	setup    int            // and until the tool's installer has ended
	wg       WGFacts        //
	busy     int            // so many times Windows does not uninstall
	holds    map[string]int // so many tries fail
	network  int            // so many looks find Windows' entry of the network
	forgot   bool
	foreign  bool   // the work folder is not ours
	forgetNo error  // Windows does not mark the service
	at       string // when this is done, call it
	then     func()
}

const itsCode = "{11111111-2222-3333-4444-555555555555}"

// ourWireGuard: the tool installed it a while ago and completed its note.
func ourWireGuard() WGFacts {
	e := WGEntry{Code: itsCode, InstallSource: workFolder + `\`, InstallDate: "20261228"}
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	return WGFacts{Note: WGNote{Installing: true, Installed: true, WGEntry: e, FolderCreated: at}, Program: true, Entries: []WGEntry{e}, FolderCreated: at}
}

const guardPath = Folder + `\` + GuardName

func newLeft() *fakeLeft {
	l := &fakeLeft{files: map[string]bool{guardPath: true}, holds: map[string]int{}, tunnel: 2, setup: 2, busy: 1, network: 2, wg: ourWireGuard()}
	for _, n := range append([]string{ExeName}, streamFiles...) {
		l.files[Folder+`\`+n] = true
	}
	for _, n := range append([]string{recordName}, workFiles...) {
		l.files[workFolder+`\`+n] = true
	}
	return l
}

func (l *fakeLeft) do(what string) {
	l.did = append(l.did, what)
	if what == l.at && l.then != nil {
		l.then()
	}
}
func (l *fakeLeft) UndoCtrlAltDel() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("sas")
	l.sasGone = l.sas == nil
	return l.sas
}
func (l *fakeLeft) Installing(tool uint32) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if tool != 1234 {
		return false
	}
	l.setup--
	return l.setup >= 0
}
func (l *fakeLeft) WireGuard() WGFacts { l.mu.Lock(); defer l.mu.Unlock(); return l.wg }
func (l *fakeLeft) Uninstall(code string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("uninstall " + code)
	if l.busy != 0 {
		l.busy--
		return false, errors.New("1618")
	}
	l.wg.Program, l.wg.Entries = false, nil
	return true, nil
}
func (l *fakeLeft) ForgetWireGuard() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("forget the note")
	l.wg.Note = WGNote{}
	return nil
}
func (l *fakeLeft) ForgetNetwork() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("network")
	if l.network > 0 {
		l.network--
		return true, nil
	}
	return false, nil
}
func (l *fakeLeft) Say(line string) { l.mu.Lock(); l.said += line + "\n"; l.mu.Unlock() }
func (l *fakeLeft) Retire() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keepName != nil {
		return exePath, l.keepName
	}
	delete(l.files, exePath)
	l.files[retiredPath] = true
	return retiredPath, nil
}
func (l *fakeLeft) ForgetService() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("forget")
	l.forgot = l.forgetNo == nil
	return l.forgetNo
}
func (l *fakeLeft) EndTunnel() (TunnelOwner, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.do("tunnel")
	if l.taken {
		return TunnelForeign, nil
	}
	if l.whose != nil {
		return TunnelNone, l.whose
	}
	if l.tunnel > 0 {
		l.tunnel--
		return TunnelOurs, errors.New("1061")
	}
	return TunnelNone, nil
}
func (l *fakeLeft) Ours(string) error {
	if l.foreign {
		return errors.New("a link")
	}
	return nil
}
func (l *fakeLeft) Remove(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if p == workFolder || p == Folder || p == parentFolder {
		for f := range l.files {
			if strings.HasPrefix(f, p) {
				return errors.New("145")
			}
		}
		l.do("remove " + p)
		return nil
	}
	if l.holds[p] != 0 {
		l.holds[p]--
		return errors.New("32")
	}
	if !l.files[p] {
		return os.ErrNotExist
	}
	delete(l.files, p)
	l.do("remove " + p)
	return nil
}
func (l *fakeLeft) CloseLog() { l.mu.Lock(); l.do("close log"); l.mu.Unlock() }
func (l *fakeLeft) AtRestart(p string) error {
	l.mu.Lock()
	l.restart = append(l.restart, p)
	l.mu.Unlock()
	return nil
}

// there: what is left when Windows has started again and did what it was told.
func (l *fakeLeft) there() (list []string) {
	for f := range l.files {
		if !slices.Contains(l.restart, f) {
			list = append(list, f)
		}
	}
	slices.Sort(list)
	return list
}

const (
	exePath    = Folder + `\` + ExeName
	recordPath = workFolder + `\` + recordName

	retiredPath = Folder + `\gone-01234567.exe`
)

func tidy(l *fakeLeft, stop <-chan struct{}) string {
	var log strings.Builder
	tidyUp(l, 1234, stop, time.Microsecond, func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) })
	return log.String()
}

func TestAKilledToolLeavesNothing(t *testing.T) {
	l := newLeft()
	l.holds[Folder+`\`+WorkerLog] = 3
	tidy(l, nil)
	if got := l.there(); len(got) != 0 || !l.forgot || !l.sasGone || l.wg.Program || l.wg.Note != (WGNote{}) || l.network != 0 {
		t.Errorf("left: %q, service forgotten %v, setting undone %v, WireGuard %+v", got, l.forgot, l.sasGone, l.wg)
	}
	if want := []string{retiredPath, Folder, parentFolder}; !slices.Equal(l.restart, want) {
		t.Errorf("Windows is to delete %q", l.restart)
	}
	// The technician's things first; whoever could still finish the work goes last.
	last := -1
	for _, what := range []string{"sas", "tunnel", "uninstall " + itsCode, "forget the note", "network", "close log",
		"remove " + Folder + `\` + ServiceLog, "forget", "remove " + recordPath, "remove " + guardPath} {
		at := slices.Index(l.did, what)
		if at <= last {
			t.Errorf("%q is not in its place: %q", what, l.did)
		}
		last = at
	}
}

// The own file when Windows does not give it another name: it must not wait for the next start of Windows under the
// name that the next session's program gets.
func TestTheOwnFileKeepsItsName(t *testing.T) {
	l := newLeft()
	l.keepName = errors.New("5")
	if tidy(l, nil); len(l.restart) != 0 || !slices.Equal(l.there(), []string{exePath}) || !strings.Contains(l.said, exePath+" stays") {
		t.Errorf("at the restart %q, there %q, said %s", l.restart, l.there(), l.said)
	}
}

// Somebody else's tunnel with our tunnel's name: it and Windows' entry of its network stay, and
// all of ours goes.
func TestSomebodyElsesTunnelStays(t *testing.T) {
	l := newLeft()
	l.taken = true
	l.wg.Tunnels = []string{tunnelService}
	log := tidy(l, nil)
	if got := l.there(); len(got) != 0 || l.network != 2 || !l.wg.Program || !l.forgot {
		t.Errorf("there: %q, looks at the network %d, WireGuard %v, service forgotten %v", got, l.network, l.wg.Program, l.forgot)
	}
	if !strings.Contains(log, "somebody else's") {
		t.Errorf("it is not said:\n%s", log)
	}
	for image, want := range map[string]bool{
		`"C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "` + workFolder + `\plsupport.conf"`:                                   true,
		`"C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "` + strings.ToUpper(workFolder) + `\plsupport.conf"`:                  true,
		`"C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "C:\Program Files\WireGuard\Data\Configurations\plsupport.conf.dpapi"`: false,
		`"C:\Program Files\WireGuard\wireguard.exe" /tunnelservice C:\Users\maria\plsupport.conf`:                                         false,
		`"` + workFolder + `\plsupport.conf"`: false,
		"":                                    false,
	} {
		if tunnelIsOurs(image) != want {
			t.Errorf("%s: not %v", image, want)
		}
	}
}

// Windows does not say whose the tunnel with our name is: Windows' entry of its network stays, and the service too, which
// asks again later.
func TestATunnelOfWhomNobodyKnows(t *testing.T) {
	l := newLeft()
	l.whose = errors.New("5")
	if tidy(l, nil); l.network != 2 || l.forgot {
		t.Errorf("looks at the network %d, service forgotten %v", l.network, l.forgot)
	}
	l.whose, l.tunnel = nil, 1
	if tidy(l, nil); l.network != 0 || !l.forgot || len(l.there()) != 0 {
		t.Errorf("the next time: looks at the network %d, service forgotten %v, there %q", l.network, l.forgot, l.there())
	}
}

// A person's tunnel saved in WireGuard under our tunnel's name, switched off and so without a service, stays.
func TestASavedTunnelStays(t *testing.T) {
	const saved = `C:\Program Files\WireGuard\Data\Configurations\plsupport.conf.dpapi`
	l := newLeft()
	l.files[saved] = true
	l.wg.Configs = []string{"plsupport.conf.dpapi"}
	tidy(l, nil)
	if got := l.there(); !slices.Equal(got, []string{saved}) || !l.wg.Program || !l.forgot {
		t.Errorf("there: %q, WireGuard %v, service forgotten %v", got, l.wg.Program, l.forgot)
	}
	for _, f := range []string{"leftovers.go", "leftovers_windows.go", "wireguard_windows.go"} {
		if b, _ := os.ReadFile(f); len(b) == 0 || strings.Contains(string(b), "dpapi") {
			t.Errorf("%s names a saved tunnel's settings", f)
		}
	}
}

// No path that is deleted lies where an ordinary user can make folders.
func TestEveryPathIsUnderProgramFiles(t *testing.T) {
	for _, p := range []string{Folder, workFolder} {
		if !strings.HasPrefix(p, `C:\Program Files\`) {
			t.Errorf("%s", p)
		}
	}
	for _, f := range []string{"leftovers.go", "leftovers_windows.go", "wireguard_windows.go"} {
		b, _ := os.ReadFile(f)
		code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(b), "")
		if len(b) == 0 || strings.Contains(code, "ProgramData") {
			t.Errorf("%s names a place of every user's", f)
		}
	}
}

// Something does not go: the service, guard.json and the record stay, so that the next start of Windows or of
// the tool goes on; the log stays and says what it was. Everything else goes all the same.
func TestWhatStaysIsTriedAgain(t *testing.T) {
	for name, set := range map[string]func(l *fakeLeft){
		"the setting":             func(l *fakeLeft) { l.sas = errors.New("5") },
		"the tunnel":              func(l *fakeLeft) { l.tunnel = 1 << 30 },
		"the installer":           func(l *fakeLeft) { l.setup = 1 << 30 },
		"WireGuard":               func(l *fakeLeft) { l.busy = -1 },
		"the network's entry":     func(l *fakeLeft) { l.network = 1 << 30 },
		"a silent Windows":        func(l *fakeLeft) { l.wg.Failed = errors.New("1115") },
		"a file of the program's": func(l *fakeLeft) { l.holds[Folder+`\`+PubName] = -1 },
		"a file of the tool's":    func(l *fakeLeft) { l.holds[workFolder+`\plsupport.conf`] = -1 },
		"the service's entry":     func(l *fakeLeft) { l.forgetNo = errors.New("5") },
		"a folder not ours":       func(l *fakeLeft) { l.foreign = true },
	} {
		l := newLeft()
		set(l)
		log := tidy(l, nil)
		if !l.files[recordPath] || !l.files[guardPath] || !l.files[exePath] || l.forgot || len(l.restart) != 0 {
			t.Errorf("%s: nobody can go on: %q, forgotten %v, at the restart %q", name, l.there(), l.forgot, l.restart)
		}
		if l.files[Folder+`\`+ConfigName] {
			t.Errorf("%s: and nothing else was removed", name)
		}
		if !strings.Contains(log, "stays for now") || !strings.Contains(l.said, "stays for now") {
			t.Errorf("%s: it is not said:\n%s", name, log)
		}
		if name == "a folder not ours" && !l.files[workFolder+`\plsupport.conf`] {
			t.Error("a file was removed from a folder that is not ours")
		}
		// The next time it goes, and nothing is left.
		next := newLeft()
		next.files, next.wg = l.files, l.wg
		next.wg.Failed = nil
		if tidy(next, nil); len(next.there()) != 0 || !next.forgot {
			t.Errorf("%s: the next time: %q", name, next.there())
		}
	}
}

// The tool is opened again, or Windows ends: whoever asks for the stop does the rest.
func TestAStopEndsTheTidyingUp(t *testing.T) {
	for _, at := range []string{"sas", "tunnel", "uninstall " + itsCode, "forget the note", "network", "close log", "remove " + workFolder + `\plsupport.conf`} {
		l, stop := newLeft(), make(chan struct{})
		l.at, l.then = at, func() { l.then = nil; close(stop) }
		tidy(l, stop)
		if last := l.did[len(l.did)-1]; last != at && !(at == "uninstall "+itsCode && last == "forget the note") {
			t.Errorf("stopped at %q and went on to %q", at, last)
		}
		if !l.files[recordPath] || !l.files[guardPath] || l.forgot || len(l.restart) != 0 {
			t.Errorf("stopped at %q: %q, at the restart %q", at, l.there(), l.restart)
		}
	}
}

// WireGuard goes only when the tool's own note says so and nothing speaks against it.
func TestWhoseWireGuardIsIt(t *testing.T) {
	halfway := func(f *WGFacts) { f.Note = WGNote{Installing: true} }
	for name, c := range map[string]struct {
		change func(f *WGFacts)
		want   wgAnswer
	}{
		"ours":                                    {func(*WGFacts) {}, wgUninstall},
		"the product code in small letters":       {func(f *WGFacts) { f.Note.Code = strings.ToLower(f.Note.Code) }, wgUninstall},
		"killed before the note was completed":    {halfway, wgUninstall},
		"and Windows wrote no last backslash":     {func(f *WGFacts) { halfway(f); f.Entries[0].InstallSource = strings.ToUpper(workFolder) }, wgUninstall},
		"it was here before us: no note":          {func(f *WGFacts) { f.Note = WGNote{} }, wgNothing},
		"Windows did not say":                     {func(f *WGFacts) { f.Failed = errors.New("5") }, wgAskAgain},
		"halfway, from somebody else's folder":    {func(f *WGFacts) { halfway(f); f.Entries[0].InstallSource = `C:\Users\maria\Downloads\` }, wgForget},
		"halfway, from a folder below ours":       {func(f *WGFacts) { halfway(f); f.Entries[0].InstallSource = workFolder + `\x\` }, wgForget},
		"halfway, nothing came of it":             {func(f *WGFacts) { halfway(f); f.Entries, f.Program = nil, false }, wgForget},
		"halfway, and still at it":                {func(f *WGFacts) { halfway(f); f.Entries = nil }, wgAskAgain},
		"halfway, no source is said":              {func(f *WGFacts) { halfway(f); f.Entries[0].InstallSource = "" }, wgAskAgain},
		"another product code":                    {func(f *WGFacts) { f.Entries[0].Code = "{99999999-2222-3333-4444-555555555555}" }, wgForget},
		"no product code":                         {func(f *WGFacts) { f.Entries[0].Code = "WireGuard /x"; f.Note.Code = "WireGuard /x" }, wgForget},
		"installed on another day":                {func(f *WGFacts) { f.Entries[0].InstallDate = "20261229" }, wgForget},
		"installed from elsewhere":                {func(f *WGFacts) { f.Entries[0].InstallSource = `D:\` }, wgForget},
		"a new folder":                            {func(f *WGFacts) { f.FolderCreated = f.FolderCreated.Add(time.Second) }, wgForget},
		"no time of the folder on either side":    {func(f *WGFacts) { f.FolderCreated, f.Note.FolderCreated = time.Time{}, time.Time{} }, wgForget},
		"two of them":                             {func(f *WGFacts) { f.Entries = append(f.Entries, f.Entries[0]) }, wgForget},
		"the 32-bit one":                          {func(f *WGFacts) { f.Entries[0].View32 = true }, wgForget},
		"somebody uninstalled it":                 {func(f *WGFacts) { f.Entries, f.Program = nil, false }, wgForget},
		"our tunnel is still there":               {func(f *WGFacts) { f.OurTunnel = true }, wgAskAgain},
		"somebody else's with the name of ours":   {func(f *WGFacts) { f.Tunnels = []string{tunnelService} }, wgForget},
		"the person's own tunnel":                 {func(f *WGFacts) { f.Tunnels = []string{"WireGuardTunnel$office"} }, wgForget},
		"the person's own settings":               {func(f *WGFacts) { f.Configs = []string{"office.conf.dpapi"} }, wgForget},
		"halfway, and the person uses it already": {func(f *WGFacts) { halfway(f); f.Configs = []string{"office.conf.dpapi"} }, wgForget},
		"its window was opened":                   {func(f *WGFacts) { f.Manager = true }, wgForget},
		"a setting for it":                        {func(f *WGFacts) { f.Policy = true }, wgForget},
		"a managed PC":                            {func(f *WGFacts) { f.Managed = true }, wgForget},
	} {
		f := ourWireGuard()
		c.change(&f)
		got, code, why := aboutWireGuard(f)
		if got != c.want || why == "" || (code != "") != (got == wgUninstall) {
			t.Errorf("%s: %d %q (%s), want %d", name, got, code, why, c.want)
		}
		// And whatever is not uninstalled is there afterwards, with everything else gone.
		if got == wgForget || got == wgNothing {
			l := newLeft()
			l.wg = f
			log := tidy(l, nil)
			if l.wg.Program != f.Program || len(l.wg.Entries) != len(f.Entries) || l.wg.Note != (WGNote{}) || len(l.there()) != 0 {
				t.Errorf("%s: %+v, left %q", name, l.wg, l.there())
			}
			if !strings.Contains(log, why) {
				t.Errorf("%s: the log does not say why", name)
			}
		}
	}
}

// Whatever ended the service: it removes nothing while the tool lives, because the tool does.
func TestOnlyWhenTheToolIsGone(t *testing.T) {
	r := start(t, newHost())
	r.worker()
	r.h.person()
	r.ends(ExitPersonEnd)
	if r.h.left != nil {
		t.Error("the tool lives, and its things were removed")
	}

	r = start(t, newHost())
	r.worker()
	close(r.h.parentDone)
	r.ends(ExitToolGone)
	if r.h.left == nil || len(r.h.left.there()) != 0 {
		t.Error("the tool is gone, and its things are there")
	}
	if w := r.h.workers[0]; !w.dead() {
		t.Error("and the worker lives")
	}

	// It was killed between the start of the service and the first look at it.
	h := newHost()
	close(h.parentDone)
	if code := runOnce(t, h); code != ExitRefused || h.left == nil || len(h.left.there()) != 0 {
		t.Errorf("ended with %d, left %v", code, h.left)
	}

	// Asked to stop, and the tool is gone too: a new start of the tool is at work.
	r = start(t, newHost())
	r.worker()
	close(r.stop)
	close(r.h.parentDone)
	select {
	case <-r.code:
	case <-time.After(5 * time.Second):
		t.Fatal("it does not end")
	}
	if r.h.left != nil {
		t.Error("two programs remove the same things")
	}
}

// A config that does not fit is no session of the tool's: nothing is removed by it.
func TestARefusedConfigRemovesNothing(t *testing.T) {
	h := newHost()
	h.config = strings.Replace(h.config, `"v":1`, `"v":2`, 1)
	close(h.parentDone)
	if runOnce(t, h); h.left != nil {
		t.Error("something was removed")
	}
}

// ── before config.json ───────────────────────────────────────────────────────────

func guardJSON() string {
	return `{"v":1,"version":"` + testVersion + `","tool":{"pid":1234,"image":"C:\\Users\\Μαρία\\ProxyLinkSupport.exe","created":133790000000000000},"windows_session":1}`
}

func guarding() *fakeHost {
	h := newHost()
	h.guard, h.noConfig = guardJSON(), true
	return h
}

func TestTheServiceWatchesUntilTheSettingsCome(t *testing.T) {
	h := guarding()
	r := start(t, h)
	time.Sleep(3 * tickEvery)
	if got := strings.Join(h.acts(), ", "); got != "guard, log, parent 1234" {
		t.Errorf("before the settings: %s", got)
	}
	r.set(func(h *fakeHost) { h.noConfig = false })
	w := r.worker()
	close(r.stop)
	if r.ends(ExitStopped); !w.dead() || h.left != nil {
		t.Error("the end is not an ordinary one")
	}
}

func TestAToolThatIsKilledBeforeTheSettingsCame(t *testing.T) {
	for name, change := range map[string]func(h *fakeHost){
		"killed":                                        func(h *fakeHost) { time.AfterFunc(tickEvery, func() { close(h.parentDone) }) },
		"gone before the first look":                    func(h *fakeHost) { close(h.parentDone) },
		"after a restart: no such process":              func(h *fakeHost) { h.parentErr = ErrToolGone; h.noConfig = false },
		"after a restart: another program":              func(h *fakeHost) { h.facts.Image = `C:\Windows\explorer.exe`; h.noConfig = false },
		"after a restart: the tool, but new":            func(h *fakeHost) { h.facts.Created++ },
		"a new process whose path Windows does not say": func(h *fakeHost) { h.facts.Created++; h.factsErr = errors.New("5") },
		"guard.json cannot be read at first":            func(h *fakeHost) { h.guardFails = 3; close(h.parentDone) },
	} {
		h := guarding()
		change(h)
		if code := runOnce(t, h); code != ExitToolGone || h.left == nil || len(h.left.there()) != 0 {
			t.Errorf("%s: ended with %d, left %v", name, code, h.left)
		}
		if h.started() != 0 || h.pubBin() != nil {
			t.Errorf("%s: a session began", name)
		}
	}
}

// Windows does not say whether the tool lives: nothing is removed under it, and it is asked again.
func TestNoAnswerAboutTheToolRemovesNothing(t *testing.T) {
	h := guarding()
	h.parentErr = errors.New("access denied")
	r := start(t, h)
	time.Sleep(3 * tickEvery)
	if h.left != nil || !strings.Contains(h.log(), "access denied") {
		t.Errorf("left %v, log %s", h.left, h.log())
	}
	r.set(func(h *fakeHost) { h.parentErr, h.noConfig = nil, false })
	r.worker()
	close(r.stop)
	r.ends(ExitStopped)

	h = guarding() // and a stop while it watches ends it, and touches nothing
	r = start(t, h)
	time.Sleep(2 * tickEvery)
	close(r.stop)
	if r.ends(ExitStopped); h.left != nil {
		t.Error("something was removed")
	}
}

func TestAGuardThatDoesNotFitIsNoSessionOfTheTools(t *testing.T) {
	for name, change := range map[string][2]string{
		"another v":       {`"v":1`, `"v":2`},
		"an extra key":    {`"v":1`, `"v":1,"x":1`},
		"no version":      {`"version":"` + testVersion + `",`, ``},
		"another version": {testVersion, "9.9.9"},
		"no process":      {`"pid":1234`, `"pid":0`},
		"session 0":       {`"windows_session":1`, `"windows_session":0`},
		"half of it":      {`"windows_session":1}`, ``},
	} {
		h := guarding()
		h.guard = strings.Replace(h.guard, change[0], change[1], 1)
		if h.guard == guardJSON() {
			t.Fatalf("%s: nothing was changed", name)
		}
		close(h.parentDone)
		if code := runOnce(t, h); code != ExitRefused || h.left != nil {
			t.Errorf("%s: ended with %d, left %v", name, code, h.left)
		}
	}
}

// A guard.json that cannot be read for long is no session of the tool's either, but somebody can hear of it.
func TestAGuardThatCannotBeReadIsSaid(t *testing.T) {
	h := guarding()
	h.guardFails = -1
	r := start(t, h)
	select {
	case code := <-r.code:
		if code != ExitRefused {
			t.Errorf("ended with %d", code)
		}
	case <-time.After(guardTries*tickEvery + 10*time.Second):
		t.Fatal("it does not end")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.left != nil || !strings.Contains(h.said, "sharing violation") {
		t.Errorf("left %v, said %q", h.left, h.said)
	}
}

func TestTheNamesAreInOurOwnPlaces(t *testing.T) {
	if parentFolder+`\stream` != Folder {
		t.Error("the places")
	}
	for file, words := range map[string][]string{
		"leftovers_windows.go": {"registry", "exec.", "RemoveAll", "ReadDir", "uvnc"},
		"wireguard_windows.go": {"RemoveAll", "uvnc", "CreateKey", "SetStringValue", "SetDWordValue"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, no := range words {
			if strings.Contains(string(b), no) {
				t.Errorf("%s names %s", file, no)
			}
		}
	}
}

// What a power cut left of our tunnel's adapter goes; what is, or was, somebody else's stays, and so does Windows' count
// of the WireGuard adapters while one of those is known.
func TestWhichDeadAdaptersAreOurs(t *testing.T) {
	const a, b = "{A8A9BF43-4B42-BDC9-D49D-1792102EA439}", "{B8A9BF43-4B42-BDC9-D49D-1792102EA439}"
	wg := `SWD\WireGuard\`
	ours := adapter{id: a, name: "plsupport", device: `SWD\WIREGUARD\` + a}
	for name, c := range map[string]struct {
		all   []adapter
		dead  string
		alone bool
	}{
		"ours alone":                       {[]adapter{ours}, a, true},
		"beside a network card":            {[]adapter{ours, {id: b, name: "Ethernet", device: `PCI\VEN_8086`, present: true}}, a, true},
		"beside a WireGuard tunnel":        {[]adapter{ours, {id: b, name: "office", device: wg + b, present: true}}, a, false},
		"beside a dead one of another":     {[]adapter{{id: b, name: "office", device: wg + b}, ours}, a, false},
		"two of ours":                      {[]adapter{ours, {id: b, name: "plsupport", device: wg + b}}, a + b, true},
		"still a device":                   {[]adapter{{id: a, name: "plsupport", device: wg + a, present: true}}, "", false},
		"our name on another kind":         {[]adapter{{id: a, name: "plsupport", device: `ROOT\NET\0000`}}, "", false},
		"the device of another connection": {[]adapter{{id: a, name: "plsupport", device: wg + b}}, "", false},
		"no number":                        {[]adapter{{id: `..\x`, name: "plsupport", device: wg + `..\x`}}, "", false},
		"none":                             {nil, "", false},
	} {
		if dead, alone := deadAdapters(c.all); strings.Join(dead, "") != c.dead || alone != c.alone {
			t.Errorf("%s: %v %v", name, dead, alone)
		}
	}
}
