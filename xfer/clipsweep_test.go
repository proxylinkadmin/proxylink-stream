// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build !support

package xfer

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// sweepRig: a PC whose service has a Sweeper; the test is the service's loop.
type sweepRig struct {
	*pasteRig
	sw     *Sweeper
	mu     sync.Mutex
	starts int
	broken error
}

const console = 1

func newSweepRig(t *testing.T) *sweepRig {
	t.Helper()
	r := &sweepRig{pasteRig: newPasteRig(t, mayPaste)}
	r.sw = r.sweeper()
	r.svc.Sweep = r.sw
	return r
}

// sweeper: that of a service which just started.
func (r *sweepRig) sweeper() *Sweeper {
	return &Sweeper{Keep: 50 * time.Millisecond,
		User: func(uint32) (string, error) { return r.svc.User() },
		Start: func(uint32) (io.ReadCloser, io.WriteCloser, func(), error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.starts++; r.broken != nil {
				return nil, nil, nil, r.broken
			}
			return r.startHelper()
		}}
}

func (r *sweepRig) count() int { r.mu.Lock(); defer r.mu.Unlock(); return r.starts }

// settle: looks until nothing is due and nothing runs.
func (r *sweepRig) settle(s *Sweeper) {
	r.t.Helper()
	eventually(r.t, "the sweeper has nothing left to do", func() bool {
		s.Look(time.Now(), console)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, t := range s.at {
			if t.running || !t.due.IsZero() {
				return false
			}
		}
		return true
	})
}

func (r *sweepRig) paste(n int, name string) {
	r.t.Helper()
	r.mustSend(n, "", name, []byte("one"))
	r.want(OK, ClipFiles, uint32(n), 1)
}

func hasFile(m *MemFS, p string) bool { return slices.Contains(m.Paths(), p) }

func (r *sweepRig) nothing() {
	r.t.Helper()
	if w, _ := r.clip.now(); w != "" {
		r.t.Errorf("on the clipboard: %q", w)
	}
	if left := r.fs.Paths(); len(left) != 0 || r.fs.Has(clipDisk+`\ProxyLink`) {
		r.t.Errorf("on the disk: %q, our folder there: %v", left, r.fs.Has(clipDisk+`\ProxyLink`))
	}
}

// The service was killed: its timers, its record and its helpers are gone. The next one finds everything.
func TestAfterAKillTheNextServiceCleansUp(t *testing.T) {
	r := newSweepRig(t)
	r.paste(1, "a.txt")
	r.paste(2, "b.txt")
	next := r.sweeper() // knows nothing of the session
	next.Keep = 300 * time.Millisecond
	r.fs.DirMod = map[string]time.Time{strings.ToLower(clipDisk + `\ProxyLink\Clipboard\` + sessionName(r.sid)): time.Now()}
	next.Look(time.Now(), console)
	eventually(t, "the clipboard is emptied at once", func() bool { w, _ := r.clip.now(); return w == "" })
	if !r.fs.Has(r.dir(2)) {
		t.Fatal("a program may still be copying out of it")
	}
	r.settle(next)
	r.nothing()
	if n := r.count(); n < 2 || n > 4 {
		t.Errorf("%d helpers", n)
	}
	// and then it is quiet
	n := r.count()
	for i := 0; i < 50; i++ {
		next.Look(time.Now(), console)
	}
	r.settle(next)
	if r.count() != n {
		t.Error("it goes on looking for nothing")
	}
}

// The service stops: all of it goes, however young, while the session never got to its end.
func TestTheEndOfTheServiceLeavesNothing(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Keep = time.Hour
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	r.paste(1, "a.txt")
	if !r.sw.Finish(3 * time.Second) {
		t.Error("it says something is left")
	}
	r.nothing()
	n := r.count()
	r.sw.Soon()
	r.sw.Look(time.Now(), console)
	time.Sleep(50 * time.Millisecond)
	if r.count() != n {
		t.Error("a look after the end")
	}
}

// A program has a file open: Finish tries again, says so in time, and does not hang.
func TestTheEndOfTheServiceIsBounded(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	r.paste(1, "a.txt")
	held := strings.ToLower(r.dir(1) + `\a.txt`)
	set := func(v bool) { r.fs.mu.Lock(); r.fs.Act.Used = map[string]bool{held: v}; r.fs.mu.Unlock() }
	set(true)
	began := time.Now()
	if r.sw.Finish(time.Second) || time.Since(began) > 1500*time.Millisecond {
		t.Errorf("after %s", time.Since(began))
	}
	if w, _ := r.clip.now(); w != "" {
		t.Error("the clipboard waits for the file")
	}
	next := r.sweeper()
	next.Know(console)
	go func() { time.Sleep(300 * time.Millisecond); set(false) }()
	if !next.Finish(3 * time.Second) {
		t.Error("the file was closed in time")
	}
	r.nothing()
	// a helper that never answers
	hang := &Sweeper{User: r.sw.User, Start: func(uint32) (io.ReadCloser, io.WriteCloser, func(), error) {
		or, ow := io.Pipe()
		ir, iw := io.Pipe()
		go io.Copy(io.Discard, ir)
		return or, iw, func() { ow.Close() }, nil
	}}
	hang.Know(console)
	began = time.Now()
	if hang.Finish(300*time.Millisecond) || time.Since(began) > time.Second {
		t.Errorf("a hanging helper: after %s", time.Since(began))
	}
}

// Somebody else is at the console when the session ends: it goes when the first user is back, and not before.
func TestAUserWhoComesBackIsCleanedUpFor(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	r.paste(1, "a.txt")
	r.setUser("S-boris")
	r.svc.EndPastes(r.sid)
	time.Sleep(150 * time.Millisecond) // the end, and the 10 minutes
	if w, _ := r.clip.now(); w != "files" || !r.fs.Has(r.dir(1)) {
		t.Fatal("somebody else's process touched it")
	}
	r.setUser("")
	r.settle(r.sw)
	r.setUser("S-anna")
	r.settle(r.sw)
	r.nothing()
}

// The same Windows session, another user and the first one again, with no session of ours between: each is looked at when they
// come to the screen.
func TestEveryUserIsLookedAtWhenTheyCome(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	for i, who := range []string{"S-boris", "S-anna"} {
		n := r.count()
		r.setUser(who)
		r.settle(r.sw)
		if r.count() != n+1 {
			t.Errorf("%d: %s came, %d looks", i, who, r.count()-n)
		}
	}
}

// A look whose list was made just before a paste began does not know that paste: its folder is new, and that keeps it.
func TestALookThatMissedAPasteLeavesItsFolder(t *testing.T) {
	r := newSweepRig(t)
	r.paste(1, "a.txt")
	r.fs.mu.Lock()
	r.fs.DirMod = map[string]time.Time{strings.ToLower(clipDisk + `\ProxyLink\Clipboard\` + sessionName(r.sid)): time.Now()}
	r.fs.mu.Unlock()
	late := r.sweeper() // its list is empty
	late.Keep = time.Hour
	if res := late.sweep(console, "S-anna", false); res != Busy || !hasFile(r.fs, r.dir(1)+`\a.txt`) {
		t.Errorf("%s: a paste that just began is gone", res)
	}
}

// A program holds a file while the session's clean up runs: the sweeper takes it later, without waiting for a restart.
func TestACleanUpThatFailsIsDoneLater(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	r.paste(1, "a.txt")
	r.settle(r.sw) // the look its own helper asked for
	held := strings.ToLower(r.dir(1) + `\a.txt`)
	set := func(v bool) { r.fs.mu.Lock(); r.fs.Act.Used = map[string]bool{held: v}; r.fs.mu.Unlock() }
	set(true)
	r.svc.EndPastes(r.sid)
	time.Sleep(200 * time.Millisecond) // both of its tries are over
	if !hasFile(r.fs, r.dir(1)+`\a.txt`) {
		t.Fatal("the test needs it held")
	}
	set(false)
	r.settle(r.sw)
	r.nothing()
}

// What is somebody's now stays, whoever else comes and goes and however old it is; the user's own things always stay.
func TestTheSweepLeavesWhatIsNotLost(t *testing.T) {
	r := newSweepRig(t)
	root := clipDisk + `\ProxyLink\Clipboard\`
	r.paste(1, "a.txt")
	r.fs.DirMod = map[string]time.Time{strings.ToLower(root + sessionName(r.sid)): time.Now().Add(-48 * time.Hour)}
	r.fs.Mkdir(root + `aaaaaaaaaaaaaaaa\1`)
	r.fs.Put(root+`aaaaaaaaaaaaaaaa\1\old.txt`, nil)
	r.fs.Mkdir(root + `my folder`)
	r.fs.Put(root+`my folder\x`, nil)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	if w, _ := r.clip.now(); w != "files" || !hasFile(r.fs, r.dir(1)+`\a.txt`) {
		t.Error("a running session lost its paste")
	}
	if r.fs.Has(root+`aaaaaaaaaaaaaaaa`) || !hasFile(r.fs, root+`my folder\x`) {
		t.Error("the lost one stays, or the user's own folder went")
	}
	// the ends of others' sessions, and a refused put, do not take the mark that is there out of the list
	r.clip.fail = errors.New("held")
	r.mustSend(2, "", "b.txt", []byte("two"))
	r.want(InUse, ClipFiles, 2, 1)
	r.clip.fail = nil
	r.sw.Soon()
	r.settle(r.sw)
	if w, _ := r.clip.now(); w != "files" {
		t.Error("the paste that is still there was taken off")
	}
	r.clip.userCopies()
	r.sw.Finish(time.Second)
	if w, _ := r.clip.now(); w != "other" || !hasFile(r.fs, root+`my folder\x`) {
		t.Error("the user's own copy or folder went")
	}
}

// A files helper that starts for anything is a reason to look.
func TestAnyFilesHelperIsAReasonToLook(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	n := r.count()
	r.fs.Mkdir(clipDisk + `\ProxyLink\Clipboard\aaaaaaaaaaaaaaaa\1`)
	if _, res := r.upload([]byte("x"), upOpts{folder: KnownDownloads, name: "a.txt"}); res != OK {
		t.Fatal(res)
	}
	r.settle(r.sw)
	if r.count() == n || r.fs.Has(clipDisk+`\ProxyLink`) {
		t.Error("nobody looked")
	}
}

// An upload that is refused, or whose session ends in that moment, leaves neither a folder nor a record.
func TestARefusedPasteLeavesNoFolder(t *testing.T) {
	r := newSweepRig(t)
	r.sw.Look(time.Now(), console)
	r.settle(r.sw)
	r.fs.Volumes['C'].Free = 0
	if res := r.send(1, "", "a.txt", []byte("one")); res != DiskFull {
		t.Fatal(res)
	}
	r.settle(r.sw)
	r.nothing()
	r.sw.mu.Lock()
	defer r.sw.mu.Unlock()
	if len(r.sw.live) != 0 {
		t.Error("it is kept as somebody's")
	}
}

// What cannot be done is tried again, less and less often, and then once an hour for as long as it is there.
func TestTheSweepGoesOnLooking(t *testing.T) {
	r := newSweepRig(t)
	s := r.sweeper()
	s.Keep, r.broken = 10*time.Minute, errors.New("no")
	now := time.Now()
	var at []time.Duration
	for began := now; now.Sub(began) < 24*time.Hour; now = now.Add(2 * time.Second) {
		n := r.count()
		s.Look(now, console)
		eventually(t, "it ran", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.at[console].running })
		if r.count() != n {
			at = append(at, now.Sub(began))
		}
	}
	if n := len(at); n < sweepTries+20 || n > sweepTries+24 || at[1] != sweepSoon || at[2] != 3*sweepSoon || at[sweepTries-1] > time.Hour {
		t.Fatalf("tried at %v", at)
	}
	for i := sweepTries; i < len(at); i++ {
		if d := at[i] - at[i-1]; d < time.Hour || d > time.Hour+2*time.Second {
			t.Errorf("look %d after %s", i, d)
		}
	}
	r.broken = nil
	s.Soon()
	s.Look(time.Now(), console)
	eventually(t, "a new reason, a new look", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.at[console].running && s.at[console].tries == 0
	})
}

// The request holds what is live, and nothing with all; the helper refuses one that is not whole.
func TestTheSweepsRequest(t *testing.T) {
	s := &Sweeper{Keep: time.Second}
	a, m := [16]byte{1}, [16]byte{2}
	s.hold(a)
	s.marks(a, m)
	s.marks([16]byte{9}, m) // not held: a session that is over
	want := append(binary.BigEndian.AppendUint32(nil, 1000), 0, 1)
	want = append(append(append(want, a[:]...), 0, 1), m[:]...)
	if got := s.request(false); string(got) != string(want) {
		t.Errorf("%x", got)
	}
	if got := s.request(true); string(got) != string(make([]byte, 8)) {
		t.Errorf("all: %x", got)
	}
	h, fs, clip := pasteHelper(t)
	fs.Mkdir(clipDisk + `\ProxyLink\Clipboard\aaaaaaaaaaaaaaaa\1`)
	clip.put("files", nil, [16]byte{7})
	for _, p := range [][]byte{want[:len(want)-1], append(append([]byte{}, want...), 0), nil} {
		if r, _ := h.do(HClipSweep, p); r != BadFrame {
			t.Errorf("%x: %s", p, r)
		}
	}
	if clip.what == "" || !fs.Has(clipDisk+`\ProxyLink\Clipboard\aaaaaaaaaaaaaaaa\1`) {
		t.Error("something was done")
	}
	// the view-only build has no clipboard, and still removes the folder another build left
	if r, _ := (&helperState{fs: fs}).do(HClipSweep, make([]byte, 8)); r != OK || fs.Has(clipDisk+`\ProxyLink`) {
		t.Errorf("without a clipboard: %s", r)
	}
	// a link in our place is not followed, and is no folder of ours
	fs.Mkdir(clipDisk + `\ProxyLink`)
	fs.Mkdir(`C:\Users\anna\Documents\aaaaaaaaaaaaaaaa\1`)
	fs.Aliases[clipDisk+`\ProxyLink\Clipboard`] = `C:\Users\anna\Documents`
	if r, _ := h.do(HClipSweep, make([]byte, 8)); r != FolderIsALink || !fs.Has(`C:\Users\anna\Documents\aaaaaaaaaaaaaaaa\1`) {
		t.Errorf("a link: %s", r)
	}
}

// Somebody was switched away, or is signed in from elsewhere: they are looked for too, one after the other, and once each.
func TestEverybodyWhoIsSignedInIsLookedFor(t *testing.T) {
	r := newSweepRig(t)
	s, users := r.sweeper(), map[uint32]string{console: "S-anna", 3: "S-boris", 4: "S-carla", 5: ""}
	var mu sync.Mutex
	looked, now, most := map[uint32]int{}, 0, 0
	s.User = func(sid uint32) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if users[sid] == "" {
			return "", ErrNoUser
		}
		return users[sid], nil
	}
	s.Signed = func() []uint32 { return []uint32{console, 3, 4, 5} }
	s.Start = func(sid uint32) (io.ReadCloser, io.WriteCloser, func(), error) {
		mu.Lock()
		looked[sid]++
		now++
		most = max(most, now)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		out, in, end, err := r.startHelper()
		return out, in, func() { mu.Lock(); now--; mu.Unlock(); end() }, err
	}
	s.Look(time.Now(), console)
	s.mu.Lock()
	waiting := 0
	for _, t := range s.at {
		if t.running {
			waiting++
		}
	}
	s.mu.Unlock()
	if waiting != 1 {
		t.Errorf("%d looks began: a paste would wait for all of them", waiting)
	}
	r.settle(s)
	r.settle(s)
	if looked[console] != 1 || looked[3] != 1 || looked[4] != 1 || looked[5] != 0 || most != 1 {
		t.Errorf("looks: %v, at most %d at once", looked, most)
	}
	// boris signs out, dora comes to that session
	mu.Lock()
	users[3], users[4] = "S-dora", ""
	mu.Unlock()
	later := time.Now().Add(signedEvery)
	s.Look(later, console)
	eventually(t, "dora is looked for", func() bool { mu.Lock(); defer mu.Unlock(); return looked[3] == 2 })
	s.mu.Lock()
	if s.at[4] != nil {
		t.Error("who is signed out is still in the list")
	}
	s.mu.Unlock()
	// the end asks everybody who is there
	if n := s.Know(console); n != 2 {
		t.Errorf("knows %d", n)
	}
	got := s.FinishEach(3 * time.Second)
	if len(got) != 2 || got[console] != OK || got[3] != OK {
		t.Errorf("the last words: %v", got)
	}
}

const (
	annas   = `C:\Users\anna`
	ourRoot = clipDisk + `\ProxyLink\Clipboard`
	lost    = ourRoot + `\aaaaaaaaaaaaaaaa`
)

func leftRig(t *testing.T) *MemFS {
	_, fs, _ := pasteHelper(t)
	delete(fs.KnownF, knownLocalData) // SYSTEM's own folders are elsewhere
	fs.Mkdir(lost + `\1`)
	fs.Put(lost+`\1\customer.pdf`, nil)
	return fs
}

// The uninstall takes what a user who is away has, and nothing that is not ours.
func TestTheUninstallTakesWhatIsInAProfile(t *testing.T) {
	fs := leftRig(t)
	if l := EraseLeft(fs, annas); l.Why != nil || !l.Was || fs.Has(clipDisk+`\ProxyLink`) || !fs.Has(clipDisk) {
		t.Errorf("%+v, %v", l, fs.Paths())
	}
	if l := EraseLeft(fs, annas); l.Why != nil || l.Was {
		t.Errorf("nothing there: %+v", l)
	}
	if l := EraseLeft(fs, `C:\Users\gone`); l.Why != nil || l.Was {
		t.Errorf("no such profile: %+v", l)
	}
	fs = leftRig(t)
	keep := []string{ourRoot + `\my folder\x`, ourRoot + `\AAAAAAAAAAAAAAAA0\x`, ourRoot + `\note.txt`, clipDisk + `\ProxyLink\other.txt`, annas + `\Documents\mine.doc`}
	for _, p := range keep {
		fs.Mkdir(p[:strings.LastIndex(p, `\`)])
		fs.Put(p, nil)
	}
	l := EraseLeft(fs, annas)
	if l.Why != nil || fs.Has(lost) || len(fs.Paths()) != len(keep) {
		t.Errorf("%+v, left %v", l, fs.Paths())
	}
	// a folder of the user's inside ours is not entered, and is said
	fs = leftRig(t)
	fs.Mkdir(lost + `\1\theirs`)
	fs.Put(lost+`\1\theirs\work.doc`, nil)
	if l := EraseLeft(fs, annas); l.Why == nil || !l.Was || l.Path != ourRoot || !hasFile(fs, lost+`\1\theirs\work.doc`) {
		t.Errorf("%+v, left %v", l, fs.Paths())
	}
	// a program has it open
	fs = leftRig(t)
	fs.Act.Used = map[string]bool{strings.ToLower(lost + `\1\customer.pdf`): true}
	if l := EraseLeft(fs, annas); !errors.Is(l.Why, ErrInUse) || !l.Was || l.Path != ourRoot {
		t.Errorf("%+v", l)
	}
}

// SYSTEM deletes nothing through a link, at any level, and says what lies behind one.
func TestTheUninstallDeletesNothingThroughALink(t *testing.T) {
	const other = `C:\Users\boris\x`
	for _, at := range []string{`\AppData`, `\AppData\Local`, `\AppData\Local\ProxyLink`, `\AppData\Local\ProxyLink\Clipboard`} {
		for _, full := range []bool{true, false} {
			_, fs, _ := pasteHelper(t)
			rest := strings.TrimPrefix(ourRoot, annas+at)
			fs.Mkdir(other + rest)
			if full {
				fs.Mkdir(other + rest + `\aaaaaaaaaaaaaaaa\1`)
				fs.Put(other+rest+`\aaaaaaaaaaaaaaaa\1\a.txt`, nil)
			}
			fs.Mkdir((annas + at)[:strings.LastIndex(annas+at, `\`)])
			fs.Aliases[annas+at] = other
			l := EraseLeft(fs, annas)
			if full && (!errors.Is(l.Why, ErrLeftBehindLink) || !l.Was || !hasFile(fs, other+rest+`\aaaaaaaaaaaaaaaa\1\a.txt`)) {
				t.Errorf("%s: %+v", at, l)
			}
			if !full && (l.Why != nil || l.Was || !fs.Has(other+rest)) {
				t.Errorf("%s, nothing behind it: %+v", at, l)
			}
		}
	}
	// links with our names, in our folder
	for _, at := range []string{lost, lost + `\1`} {
		_, fs, _ := pasteHelper(t)
		fs.Mkdir(at[:strings.LastIndex(at, `\`)])
		fs.Put(`C:\Users\anna\Documents\mine.doc`, nil)
		fs.Aliases[at] = `C:\Users\anna\Documents`
		EraseLeft(fs, annas)
		if !hasFile(fs, `C:\Users\anna\Documents\mine.doc`) {
			t.Errorf("%s was followed", at)
		}
	}
	// a profile on another PC is never opened
	_, fs, _ := pasteHelper(t)
	fs.Volumes['C'].Remote = true
	if l := EraseLeft(fs, annas); l.Why == nil {
		t.Error("a profile on a share was entered")
	}
}
