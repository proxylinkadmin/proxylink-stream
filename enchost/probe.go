// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// The probe. A child started exactly as the encoder host (same
// spawner, token level, job, loader rule) but with -probe: it only reaches
// main, says its token, window station and desktop, tries a named object,
// a message-only window, opening its own process and the device key file
// (opened and closed, never read), then opens Media Foundation's H.264
// encoder and encodes a few black pictures. One line per step on stderr,
// copied into the worker's log as every child's are.
//
// The child's exit code is the probe's answer:
const (
	ProbeHardware = 0 // a hardware transform opened and gave output
	ProbeNoHW     = 4 // it ran, but no hardware transform carried it
	ProbeStepFail = 5 // a step before Media Foundation failed outright

	goRuntimeThrow = 2 // Go's runtime on a throw (fatal error), before or after main
)

// ProbeTimeout bounds one probe child.
const ProbeTimeout = 30 * time.Second

// ProbeVerdict says what one level's exit code means, in one sentence.
func ProbeVerdict(level Launch, code int, waitErr error, timedOut bool) string {
	switch {
	case timedOut:
		return fmt.Sprintf("probe %s: no answer in %s; killed", level, ProbeTimeout)
	case waitErr != nil:
		return fmt.Sprintf("probe %s: its exit code could not be read (%v)", level, waitErr)
	case code == ProbeHardware && level.HandlesOnly:
		// +handles sets lpDesktop to "", which does not
		// mean "the inherited handles": Windows may connect the child to
		// another station and desktop by its own rules. Our private desktop
		// only where the child's step 3 says WinSta0 and step 4 plenc-...
		return fmt.Sprintf("probe %s: PASS, DESKTOP NOT PROVEN: a HARDWARE encoder gave output, but on our private desktop only if "+
			"step 3 above says WinSta0 and step 4 a plenc-... desktop; any other names = it passed ON THOSE, not on the private desktop", level)
	case code == ProbeHardware:
		return fmt.Sprintf("probe %s: PASS: the child reached main and a HARDWARE encoder gave output (its lines above name it)", level)
	case code == ProbeNoHW:
		return fmt.Sprintf("probe %s: STARTS, NO HARDWARE: the child reached main but no hardware transform carried it (HardwareTried above)", level)
	case code == ProbeStepFail:
		return fmt.Sprintf("probe %s: a step before Media Foundation failed (its line above)", level)
	case uint32(code) == StatusDLLInitFailed && level.Level.PrivateDesktop() && level.HandlesOnly:
		// The desktop was NOT named; only the inherited handles
		// could connect it. A death here is not the name.
		return fmt.Sprintf("probe %s: DIES BEFORE MAIN with the desktop NOT named: %s; the name is not the cause "+
			"(the inherited handles were not enough, or not used)", level, ExitWords(code))
	case code == goRuntimeThrow:
		// Go's runtime exits 2 on a throw before main (and so does a
		// flag error of ours: the line above says which). Its "X.dll not
		// found" means LoadLibraryExW(X, SEARCH_SYSTEM32) returned NULL, error
		// not read: for winmm.dll, most likely user32's initialisation
		// failing inside it (winmm imports user32), not a missing file.
		return fmt.Sprintf("probe %s: ended with exit 2: if the line above is Go's \"fatal error: ... not found\", the child died in "+
			"Go's runtime before main (LoadLibraryExW returned NULL; for winmm.dll most likely user32's initialisation, not a missing file)", level)
	case uint32(code) == StatusDLLInitFailed && level.Level.PrivateDesktop():
		// The desktop was named in lpDesktop as well as handed
		// over; if Windows took the name, a token that cannot open it by name
		// dies here too. So this does not say "not the desktop".
		return fmt.Sprintf("probe %s: DIES BEFORE MAIN, UNDECIDED: %s; on a private desktop this does not decide the cause "+
			"(the desktop may be the cause with its handles not used, or the desktop may not be the cause)", level, ExitWords(code))
	case uint32(code) == StatusDLLInitFailed:
		return fmt.Sprintf("probe %s: DIES BEFORE MAIN: %s", level, ExitWords(code))
	}
	return fmt.Sprintf("probe %s: ended with %s", level, ExitWords(code))
}

// RunProbes starts one probe child per level, one after another, and logs
// the verdict of each. spawnFor gives the spawner for a level (HostSpawn
// with -probe). It returns the verdicts in order.
func RunProbes(levels []Launch, spawnFor func(Launch) Spawn, logf func(string, ...any), timeout time.Duration) []string {
	if timeout <= 0 {
		timeout = ProbeTimeout
	}
	var out []string
	for _, lvl := range levels {
		v := probeOne(lvl, spawnFor(lvl), timeout)
		logf("encoder host %s", v)
		out = append(out, v)
	}
	return out
}

func probeOne(lvl Launch, sp Spawn, timeout time.Duration) string {
	p, err := sp()
	if err != nil {
		return fmt.Sprintf("probe %s: did not start: %v", lvl, err)
	}
	_ = p.Stdin().Close() // the probe reads nothing
	var drain sync.WaitGroup
	drain.Add(1)
	go func() { defer drain.Done(); _, _ = io.Copy(io.Discard, io.LimitReader(p.Stdout(), 1<<20)) }()
	type res struct {
		code int
		err  error
	}
	done := make(chan res, 1)
	go func() { c, e := p.Wait(); done <- res{c, e} }()
	select {
	case r := <-done:
		drain.Wait()
		return withPid(ProbeVerdict(lvl, r.code, r.err, false), p.Pid())
	case <-time.After(timeout):
		p.Kill()
		<-done
		return withPid(ProbeVerdict(lvl, 0, nil, true), p.Pid())
	}
}

func withPid(v string, pid int) string {
	return strings.Replace(v, ":", fmt.Sprintf(" (pid %d):", pid), 1)
}

// ParseProbeLevels reads the option enc_host_probe: "all" (AllProbes) or a
// comma list of levels, each optionally "+handles" (private desktop levels
// only) and then "+detached". "" or "0" = no probe.
func ParseProbeLevels(s string) ([]Launch, error) {
	switch s {
	case "", "0":
		return nil, nil
	case "all", "1":
		return append([]Launch(nil), AllProbes...), nil
	}
	var out []Launch
	for _, w := range strings.Split(s, ",") {
		word, det := strings.CutSuffix(w, "+detached")
		word, handles := strings.CutSuffix(word, "+handles")
		if word == "" {
			return nil, fmt.Errorf("enc_host_probe %q: an empty level", s)
		}
		l, err := ParseTokenLevel(word)
		if err != nil {
			return nil, fmt.Errorf("enc_host_probe: %w", err)
		}
		if handles && !l.PrivateDesktop() {
			return nil, fmt.Errorf("enc_host_probe %q: +handles needs a private desktop level", w)
		}
		out = append(out, Launch{Level: l, Detached: det, HandlesOnly: handles})
	}
	return out, nil
}

// ProbeSpawn starts THIS program as the probe child (verb fixed:
// encoder-host -probe) through HostSpawn, exactly as the worker starts the
// encoder host at that level. The exe is never a parameter: it is
// os.Executable(), as the spawn guard (inject/spawnguard_test.go) requires
// of every encoder host start.
func ProbeSpawn(dll, store string, level Launch, logf func(string, ...any)) Spawn {
	exe, err := os.Executable()
	if err != nil {
		return func() (Proc, error) { return nil, err }
	}
	return HostSpawn(exe, []string{"encoder-host", "-dll=" + dll, "-probe", "-probe-store=" + store}, level, logf)
}
