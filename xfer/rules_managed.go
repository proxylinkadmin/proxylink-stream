// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"io"
	"strings"
	"time"
)

// What a managed PC does where the support program has a rule of its own: nothing.
// rules_support.go and ends_support.go are the other half. Each program holds one of
// the two, and neither can be switched to the other.
const supportRules = false

// noWindow: the word when no session is registered.
const noWindow = NoRight

// ends: what the support program remembers for its deleting ends.
type ends struct{}

func (s *Service) holdEnds() func()                                       { return func() {} }
func (s *Service) oldWindow([16]byte)                                     {}
func (s *Service) newWindowLocked()                                       {}
func (s *Service) endWindow()                                             {}
func (s *Service) closed() Result                                         { return OK }
func (s *Service) boundTo(now string) string                              { return now }
func (s *Service) personNow() Result                                      { return OK }
func (s *Service) personStays(*active) Result                             { return OK }
func (s *Service) named() Result                                          { return OK }
func (s *Service) windowOf(Transfer) Result                               { return OK }
func (s *Service) wordOf(_ SessionView, r Result) Result                  { return r }
func (s *Service) sweep()                                                 {}
func (s *Service) still(*active) func() Result                            { return func() Result { return OK } }
func (s *Service) givenUp(*active)                                        {}
func (s *Service) finished(*active)                                       {}
func (s *Service) over() bool                                             { return false }
func (s *Service) acting() func()                                         { return func() {} }
func (s *Service) lastCall() <-chan struct{}                              { return nil }
func (s *Service) launch() (io.ReadCloser, io.WriteCloser, func(), error) { return s.StartHelper() }

func (s *Service) opening(SessionView, Transfer) (look func() Result, opened func(Result), r Result) {
	return func() Result { return OK }, func(Result) {}, OK
}

// EndWindow, Shut, Close: only the support program's service asks for these (package supportsvc, which
// is compiled into both). ends_support.go has them.
func (s *Service) EndWindow()               {}
func (s *Service) Shut()                    {}
func (s *Service) Close(time.Duration) bool { return false }

type pipeWindow struct{}

func (s *Service) pipeBegins() *servedPipe { return &servedPipe{s: s} }
func (p *servedPipe) serves([16]byte)      {}
func (p *servedPipe) end()                 { p.s.End(false) }

func refusedHere(Transfer) Result { return OK }
func downloadName(string) Result  { return OK }

// The names and places of a change on a managed PC (the technician decides): whatever Windows lets the signed-in
// user write, by that user's own token. rules_support.go has the strict table. What stays
// for both, because it protects: the Startup folders and PowerShell's own, of every person
// (elsewhere, holdsRunPlace), a Recycle Bin's own folder (helper.go), no
// network drive, and the mark that a file came from the internet, so no drive that cannot
// keep one but a removable disk or one on USB (takesUnmarked).

// takesUnmarked: a stick or a memory card takes a file without the mark, which FAT and exFAT
// cannot keep (most sticks are one of the two, and the technician decides).
// So does a hard disk on USB, which Windows calls a fixed one. No other fixed
// disk: a cloud service's drive may say that it is FAT32.
func takesUnmarked(d Dir) bool { return d.Removable() || d.USB() }

// spareRoom: next to nothing is kept free on a removable disk, or on one with FAT or exFAT that
// takes files: Windows does not live there, and many sticks are smaller than what is kept elsewhere. 1 MiB, because the disk's own notes grow
// with a file: measured, exFAT was full before a file as large as its free space had arrived.
func spareRoom(d Dir, total uint64) uint64 {
	if d.Removable() {
		return 1 << 20
	}
	if unmarked, r := markOn(d); unmarked && r == OK {
		return 1 << 20
	}
	return spare(total)
}

// elsewhereWord: an absolute path is a place like any other.
const elsewhereWord = ""

// refusedKind: none. A driver, a .dll or a .config is a technician's everyday work.
func refusedKind(string) string { return "" }

// elsewhere: any place, but not where a file runs as somebody who did not choose it: the
// Startup and PowerShell folders of EVERY person on this PC (this one's own are refused in
// helper.go too), and PowerShell's own program folders. Windows alone does not hold this: a
// session with the full rights of an administrator writes to all of them.
func (h *helperState) elsewhere(fp string, _ bool) Result {
	p, r := h.runPlaces()
	if r != OK {
		return r
	}
	for _, s := range p.Startup {
		if under(fp, s) {
			return StartupFolder
		}
	}
	for _, s := range p.PowerShell {
		if under(fp, s) {
			return UploadPlace
		}
	}
	for _, home := range p.Homes {
		if !under(fp, home) || len(fp) <= len(home)+1 {
			continue
		}
		who, in, _ := strings.Cut(strings.TrimLeft(fp[len(home):], `\`), `\`)
		if r := inProfile(in); who != "" && r != OK {
			return r
		}
	}
	for _, one := range p.Profiles {
		if under(fp, one) && len(fp) > len(one) {
			if r := inProfile(strings.TrimLeft(fp[len(one):], `\`)); r != OK {
				return r
			}
		}
	}
	return OK
}

// holdsRunPlace: a rename or a delete of the folder p would take such a folder along, or
// (p a new name) put one there. Of a person on Windows' list also a folder that is missing.
func (h *helperState) holdsRunPlace(p string) Result {
	all, r := h.runPlaces()
	if r != OK {
		return r
	}
	for _, s := range all.Startup {
		if under(s, p) {
			return StartupFolder
		}
	}
	for _, s := range all.PowerShell {
		if under(s, p) {
			return UploadPlace
		}
	}
	return OK
}

// RunPlaces: where Windows or PowerShell runs what lies there, each folder as it is named and
// as it resolves.
type RunPlaces struct {
	Homes               []string // the folder of the profiles ("C:\Users"): any folder in it counts as a person's
	Profiles            []string // of the people on Windows' list, wherever they are
	Startup, PowerShell []string
}

// runPlaceFS: a platform that can say it. One that cannot takes no change at all.
type runPlaceFS interface {
	RunPlaces() (RunPlaces, error)
}

const startupIn = `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`

// inProfile: in, a path below a person's profile, is in their Startup or PowerShell folders,
// where Windows puts them; also in the Documents that OneDrive keeps, whatever its language
// calls them ("OneDrive - Firm\Dokumente\PowerShell").
func inProfile(in string) Result {
	if under(in, startupIn) {
		return StartupFolder
	}
	c := strings.Split(in, `\`)
	if len(c) >= 2 && strings.EqualFold(c[0], "Documents") && powerShellDir(c[1]) ||
		len(c) >= 3 && strings.HasPrefix(strings.ToLower(c[0]), "onedrive") && powerShellDir(c[2]) {
		return UploadPlace
	}
	return OK
}

// add: the profile at, with the folders Windows gives it.
func (p *RunPlaces) add(at string) {
	p.Profiles = append(p.Profiles, at)
	p.Startup = append(p.Startup, below(at, startupIn))
	p.addDocuments(below(at, "Documents"))
}

func (p *RunPlaces) addDocuments(at string) {
	p.PowerShell = append(p.PowerShell, below(at, "WindowsPowerShell"), below(at, "PowerShell"))
}

// addPrograms: PowerShell's own folders: the profile and the modules of everybody.
func (p *RunPlaces) addPrograms(system, programs []string) {
	for _, s := range system {
		p.PowerShell = append(p.PowerShell, below(s, "WindowsPowerShell"))
	}
	for _, s := range programs {
		p.addDocuments(s) // the same two names
	}
}

// lastProfiles: the list as this process read it. A folder's copy asks for it several times
// a file. Somebody who signs in for the first time meanwhile is covered by Homes.
type lastProfiles struct {
	p  RunPlaces
	at time.Time
}

const runPlacesFor = 10 * time.Second

func (h *helperState) runPlaces() (RunPlaces, Result) {
	if !h.people.at.IsZero() && time.Since(h.people.at) < runPlacesFor {
		return h.people.p, OK
	}
	fs, ok := h.fs.(runPlaceFS)
	if !ok {
		return RunPlaces{}, HelperFailed
	}
	p, err := fs.RunPlaces()
	if err != nil {
		return RunPlaces{}, HelperFailed
	}
	h.people = lastProfiles{p, time.Now()}
	return p, OK
}

// RunPlaces of a MemFS: People (memfs.go), or one person, C:\Users\anna.
func (m *MemFS) RunPlaces() (p RunPlaces, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.PeopleErr != nil {
		return p, m.PeopleErr
	}
	p.Homes = []string{`C:\Users`}
	p.addPrograms([]string{`C:\Windows\System32`, `C:\Windows\SysWOW64`}, []string{`C:\Program Files`, `C:\Program Files (x86)`})
	if m.People == nil {
		p.add(`C:\Users\anna`)
	}
	for _, at := range m.People {
		p.add(at)
		if real := m.final(at); real != at {
			p.add(real)
		}
	}
	return p, nil
}

func (h *helperState) profilesRead() Result       { return OK }
func (h *helperState) foreign(string) Result      { return OK }
func (h *helperState) holdsForeign(string) Result { return OK }
func (h *helperState) foreignDir(Dir) Result      { return OK }
func (h *helperState) ownShare(string) Result     { return OK }

func (h *helperState) notOpened(_ string, err error) Result  { return mapErr(err) }
func (h *helperState) doMore(byte, *reader) (Result, []byte) { return BadFrame, nil }
