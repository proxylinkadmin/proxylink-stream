// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package supportsvc

// Files in a support session, whole: the service, a real worker, a real files connection to a stand-in for
// our server, and package xfer's own helper and actor on a disk in memory. Only with the support tag:
// without it package xfer holds a managed PC's rules, which no support service ever runs.

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/pcctl"
	"github.com/proxylinkadmin/proxylink-stream/plss"
	"github.com/proxylinkadmin/proxylink-stream/tools/filesline"
	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

const (
	home  = `C:\Users\anna`
	downs = home + `\Downloads`
	docs  = home + `\Documents`
)

// pcDisk is the PC's disk and Windows' side of files.
type pcDisk struct {
	fuller int // how often the full rights were asked for
	fs     *xfer.MemFS

	mu      sync.Mutex
	person  string
	asked   int
	refuse  error         // no process can be started
	helpers int           // started
	actors  int           // started
	hang    chan struct{} // non-nil: no helper answers and none starts before it is closed
	slow    chan struct{} // non-nil: an action begins only when it is closed
	inAct   chan struct{} // an action was handed over
	procs   atomic.Int32  // that run now
	closed  bool
}

func newDisk() *pcDisk {
	fs := xfer.NewMemFS()
	fs.Volumes['C'] = &xfer.Volume{FS: "NTFS", Free: 100 << 30, Total: 200 << 30}
	for _, d := range []string{downs, home + `\Desktop`, docs} {
		fs.Mkdir(d)
	}
	fs.KnownF[xfer.KnownDownloads], fs.KnownF[xfer.KnownDesktop], fs.KnownF[xfer.KnownDocuments] = downs, home+`\Desktop`, docs
	return &pcDisk{fs: fs, person: xfer.MemSID, inAct: make(chan struct{}, 8)}
}

func (d *pcDisk) Person() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	if d.person == "" {
		return "", xfer.ErrNoUser
	}
	return d.person, nil
}

func (d *pcDisk) start(serve func(io.Reader, io.Writer), n *int) (io.ReadCloser, io.WriteCloser, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refuse != nil {
		return nil, nil, nil, d.refuse
	}
	*n++
	d.procs.Add(1)
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	go func() { defer d.procs.Add(-1); serve(toR, fromW); fromW.Close() }()
	return fromR, toW, func() { toR.Close(); fromW.Close() }, nil
}

func (d *pcDisk) At(uint32) {}

func (d *pcDisk) StartHelper() (io.ReadCloser, io.WriteCloser, func(), error) {
	d.mu.Lock()
	hang := d.hang
	d.mu.Unlock()
	if hang != nil {
		<-hang
	}
	return d.start(func(r io.Reader, w io.Writer) { xfer.ServeHelper(stuck{r, d}, w, d.fs) }, &d.helpers)
}

// stuck: what a helper reads, until it hangs.
type stuck struct {
	io.Reader
	d *pcDisk
}

func (s stuck) Read(b []byte) (int, error) {
	n, err := s.Reader.Read(b)
	s.d.mu.Lock()
	hang := s.d.hang
	s.d.mu.Unlock()
	if hang != nil {
		<-hang
	}
	return n, err
}

func (d *pcDisk) StartActor(user string) (io.ReadCloser, io.WriteCloser, func(), error) {
	if user != xfer.MemSID {
		return nil, nil, nil, xfer.ErrOtherUser
	}
	d.mu.Lock()
	slow := d.slow
	d.mu.Unlock()
	return d.start(func(r io.Reader, w io.Writer) {
		if slow == nil {
			xfer.ServeAction(r, w, d.fs)
			return
		}
		b := make([]byte, 4096)
		n, err := r.Read(b) // it was handed over
		if err != nil {
			return
		}
		d.inAct <- struct{}{}
		<-slow
		xfer.ServeAction(io.MultiReader(bytes.NewReader(b[:n]), r), w, d.fs)
	}, &d.actors)
}

func (d *pcDisk) StartActorFull(string) (io.ReadCloser, io.WriteCloser, func(), error) {
	d.mu.Lock()
	d.fuller++
	d.mu.Unlock()
	return nil, nil, nil, xfer.ErrNoFullRights
}

func (d *pcDisk) Close(most time.Duration) bool {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	for end := time.Now().Add(most); d.procs.Load() > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

func (d *pcDisk) parts() (p []string) {
	for _, f := range d.fs.Paths() {
		if strings.HasSuffix(f, xfer.PartSuffix) {
			p = append(p, f)
		}
	}
	return
}

func (d *pcDisk) noParts(t *testing.T, what string) {
	t.Helper()
	for i := 0; len(d.parts()) > 0; i++ {
		if i > 300 {
			t.Fatalf("%s: left on the PC: %v", what, d.parts())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func withFiles(d *pcDisk) func(*fakeHost) {
	return func(h *fakeHost) {
		h.config = strings.Replace(h.config, `"files":false`, `"files":true`, 1)
		h.files = d
	}
}

// filesWindow: a window with files, and its files connection.
func (r *together) filesWindow() *filesline.Line {
	r.t.Helper()
	r.named = plss.RightsFiles
	r.window()
	return r.line(0)
}

func (r *together) line(first uint64) *filesline.Line {
	r.t.Helper()
	select {
	case c := <-r.fls:
		c.SetDeadAfter(time.Minute)
		l, err := filesline.New(c, r.sess, "s157", r.gkey, r.key, first)
		if err != nil {
			r.t.Fatal(err)
		}
		r.t.Cleanup(l.Close)
		return l
	case <-time.After(10 * time.Second):
		r.t.Fatalf("the PC opened no files connection\n%s", r.h.log())
		return nil
	}
}

func word(t *testing.T, what string, want, got xfer.Result, err error) {
	t.Helper()
	if err != nil || got != want {
		t.Fatalf("%s: %v %v, want %v", what, got, err, want)
	}
}

// halfway: an upload with some of its bytes on the PC.
func halfway(t *testing.T, d *pcDisk, l *filesline.Line, name string) uint64 {
	t.Helper()
	id, r, err := l.Begin(xfer.KnownDownloads, name, 100_000)
	word(t, "open "+name, xfer.OK, r, err)
	if err := l.Data(id, 0, make([]byte, 40_000)); err != nil {
		t.Fatal(err)
	}
	for i := 0; len(d.parts()) == 0; i++ {
		if i > 500 {
			t.Fatal("no part")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return id
}

// firstPicture: nothing is changed before the technician was shown the desktop (xfer.Worker.Shown).
func (r *together) firstPicture() {
	r.t.Helper()
	for i := 0; r.frames() < 5; i++ {
		if i > 1000 {
			r.t.Fatal("no picture")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
}

// The whole panel, through every leg.
func TestFilesOfASupportSession(t *testing.T) {
	d := newDisk()
	r := newTogether(t, nil, withFiles(d))
	l := r.filesWindow()
	if n := <-r.h.notices; !strings.Contains(n[0], "and can copy, rename and delete files. Locking") || !strings.Contains(n[1], "να διαγράφει αρχεία. Το κλείδωμα") {
		t.Fatalf("the bar says %q", n)
	}
	r.firstPicture()
	data := bytes.Repeat([]byte("support "), 40_000)
	res, err := l.Upload(xfer.KnownDocuments, "a.txt", data)
	word(t, "upload", xfer.OK, res, err)
	if b, _ := d.fs.Get(docs + `\a.txt`); !bytes.Equal(b, data) {
		t.Fatal("another file arrived")
	}
	res, back, err := l.Download(xfer.KnownDocuments, "a.txt", len(data))
	word(t, "download", xfer.OK, res, err)
	if !bytes.Equal(back, data) {
		t.Fatal("another file came back")
	}
	res, err = l.Do(xfer.Transfer{Dir: xfer.MakeFolder, Folder: xfer.KnownDocuments, Name: "New"})
	word(t, "new folder", xfer.OK, res, err)
	res, es, err := l.List(xfer.KnownDocuments)
	word(t, "list", xfer.OK, res, err)
	res, err = l.Do(filesline.Act(xfer.KnownDocuments, filesline.Find(es, "a.txt"), "b.txt"))
	word(t, "rename", xfer.OK, res, err)
	_, es, _ = l.List(xfer.KnownDocuments)
	gone := filesline.Act(xfer.KnownDocuments, filesline.Find(es, "b.txt"), "")
	forGood := gone
	forGood.Flags = xfer.FlagPermanent
	res, err = l.Do(forGood)
	word(t, "a signed delete for good", xfer.Fields, res, err)
	res, err = l.Do(gone)
	word(t, "delete", xfer.OK, res, err)
	if _, there := d.fs.Get(docs + `\b.txt`); there || !strings.Contains(strings.Join(d.fs.Paths(), "|"), `$Recycle.Bin`) {
		t.Fatalf("not in the bin: %v", d.fs.Paths())
	}
	r.press()
	r.end(ExitPersonEnd)
	if d.asked < 2 || !d.closed || d.procs.Load() != 0 {
		t.Fatalf("asked who it is %d times, closed %v, %d processes left", d.asked, d.closed, d.procs.Load())
	}
}

// The four cases: what config.json says, and what the grant names.
func TestConfigAndGrantTogether(t *testing.T) {
	for _, c := range []struct {
		name          string
		config, grant bool
	}{{"both", true, true}, {"config only", true, false}, {"neither", false, false}, {"grant only", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			d := newDisk()
			r := newTogether(t, nil, func(h *fakeHost) {
				if c.config {
					withFiles(d)(h)
				}
			})
			if c.grant {
				r.named = plss.RightsFiles
			}
			if c.grant && !c.config { // our server broke the promise of the box: all of it ends
				r.sess = [16]byte{6: 0x40, 8: 0x80}
				r.ask(pcctl.TypeStart, pcctl.Start{Session: r.sess, MediaPort: 9, Codec: pcctl.CodecAuto, MaxKbps: 4000}.Marshal(), "start")
				r.end(ExitRefused)
				if len(r.h.notices) != 0 {
					t.Fatal("the bar was shown")
				}
				return
			}
			r.window()
			if n := <-r.h.notices; strings.Contains(n[0], "delete files") != c.grant {
				t.Errorf("the bar says %q", n[0])
			}
			if c.grant {
				l := r.line(0)
				res, _, err := l.List(xfer.KnownDownloads)
				word(t, "list", xfer.OK, res, err)
			} else {
				select {
				case <-r.fls:
					t.Error("a files connection without the right")
				case <-time.After(time.Second):
				}
			}
			r.h.mu.Lock()
			piped := r.h.piped[0] != nil
			r.h.mu.Unlock()
			if piped != c.config || (d.asked > 0) != c.config || (d.helpers > 0) != (c.config && c.grant) {
				t.Errorf("files pipe %v, asked who it is %d times, %d helpers", piped, d.asked, d.helpers)
			}
			close(r.stop)
			r.end(ExitStopped)
		})
	}
}

// A renew of ours with other rights, fewer or more: the window ends, its unfinished file is gone, the
// support session stands and the next window opens and has what its own grant says.
func TestARenewWithOtherRightsEndsOnlyTheWindow(t *testing.T) {
	for _, more := range []bool{false, true} {
		d := newDisk()
		r := newTogether(t, nil, withFiles(d))
		if more {
			r.window()
			r.named = plss.RightsFiles
		} else {
			l := r.filesWindow()
			r.firstPicture()
			halfway(t, d, l, "half.bin")
			r.named = plss.Rights
		}
		r.ask(pcctl.TypeRenew, nil, "renew")
		if why := string(r.next(pcctl.TypeStop)); !strings.Contains(why, "rights") {
			t.Errorf("the Stop says %q", why)
		}
		_ = r.srv.Write(pcctl.TypeStop, []byte("ended"))
		d.noParts(t, "after the window")
		l := r.filesWindow()
		r.firstPicture()
		res, err := l.Upload(xfer.KnownDownloads, "half.bin", []byte("the next window's"))
		word(t, "the next window's upload", xfer.OK, res, err)
		select {
		case c := <-r.code:
			t.Fatalf("the support session ended with %d\n%s", c, r.h.log())
		default:
		}
		close(r.stop)
		r.end(ExitStopped)
	}
}

// Every end of the service with half a file on the PC: it is gone when the service is.
func TestEveryEndOfTheServiceDeletes(t *testing.T) {
	for name, end := range map[string]func(r *together){
		"End session":            func(r *together) { r.press() },
		"the service is stopped": func(r *together) { close(r.stop) },
		"the tool is gone":       func(r *together) { close(r.h.parentDone) },
		"a grant was refused":    func(r *together) { r.ask(pcctl.TypeRenew, nil, "start") },
		"the notice is gone": func(r *together) {
			r.h.mu.Lock()
			lost := r.h.lost
			r.h.mu.Unlock()
			lost()
			time.Sleep(500 * time.Millisecond)
			close(r.stop)
		},
		"the console moved, stop": func(r *together) { r.set(2); time.Sleep(700 * time.Millisecond); close(r.stop) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDisk()
			r := newTogether(t, nil, withFiles(d))
			l := r.filesWindow()
			r.firstPicture()
			halfway(t, d, l, "half.bin")
			end(r)
			want, other := map[string]uint32{"End session": ExitPersonEnd, "the tool is gone": ExitToolGone, "a grant was refused": ExitRefused}[name]
			if !other {
				want = ExitStopped
			}
			r.end(want)
			if p := d.parts(); len(p) != 0 {
				t.Fatalf("left on the PC: %v\n%s", p, r.h.log())
			}
			if d.procs.Load() != 0 {
				t.Fatal("a process of ours is left")
			}
		})
	}
}

// The tool is gone, or the service ends in another way, while an upload's bytes keep coming and the worker
// still lives: the PC's last word is that the session ended. Nobody took the right away.
func TestTheWordOfAnUploadWhenTheServiceEnds(t *testing.T) {
	for name, end := range map[string]func(r *together) uint32{
		"the tool is gone":       func(r *together) uint32 { close(r.h.parentDone); return ExitToolGone },
		"End session":            func(r *together) uint32 { r.press(); return ExitPersonEnd },
		"the service is stopped": func(r *together) uint32 { close(r.stop); return ExitStopped },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisk()
			k := newHeldKeys()
			k.hang = make(chan struct{}) // the worker lives on for letGoWait
			r := newTogether(t, k, withFiles(d))
			r.named = plss.RightsFiles
			r.holding(k)
			l := r.line(0)
			r.firstPicture()
			const size, block = 100 << 20, 1000
			id, res, err := l.Begin(xfer.KnownDownloads, "half.bin", size)
			word(t, "open", xfer.OK, res, err)
			stop := make(chan struct{})
			go func() {
				for off := 0; off < size; off += block {
					select {
					case <-stop:
						return
					case <-time.After(time.Millisecond):
						if l.Data(id, off, make([]byte, block)) != nil {
							return
						}
					}
				}
			}()
			time.Sleep(200 * time.Millisecond)
			want := end(r)
			res, err = l.Ended(id, 0)
			close(stop)
			close(k.hang)
			if err != nil || res != xfer.SessionEnded {
				t.Errorf("the PC says %v %v", res, err)
			}
			r.end(want)
			d.noParts(t, name)
		})
	}
}

func (r *together) set(console uint32) { r.h.mu.Lock(); r.h.console = console; r.h.mu.Unlock() }

// The files end hangs: the helper does not answer and no other one starts. The keys are up and the picture
// is off within today's limits all the same, and the exit within the whole limit.
func TestAFilesEndThatHangsHoldsNeitherThePictureNorTheKeys(t *testing.T) {
	d := newDisk()
	k := newHeldKeys()
	r := newTogether(t, k, withFiles(d))
	r.named = plss.RightsFiles
	r.holding(k)
	l := r.line(0)
	r.firstPicture()
	halfway(t, d, l, "half.bin")
	d.mu.Lock()
	d.hang = make(chan struct{})
	defer close(d.hang)
	d.mu.Unlock()
	t0 := time.Now()
	r.press()
	for k.held() != "map[]" {
		if time.Since(t0) > letGoWait+tickEvery+500*time.Millisecond {
			t.Fatalf("still down: %s", k.held())
		}
		time.Sleep(2 * time.Millisecond)
	}
	r.end(ExitPersonEnd)
	if took := time.Since(t0); took < time.Second || took > filesWait+goneWait+answerWait+time.Second {
		t.Fatalf("it took %s", took)
	}
	if len(d.parts()) == 0 || !strings.Contains(r.h.log(), "not confirmed deleted") {
		t.Errorf("the test proves nothing: %v\n%s", d.parts(), r.h.log())
	}
}

// The worker hangs while it lets go: it is ended after letGoWait, not after the files.
func TestAWorkerThatHangsIsNotKeptForFiles(t *testing.T) {
	d := newDisk()
	d.slow = make(chan struct{})
	k := newHeldKeys()
	k.hang = make(chan struct{})
	r := newTogether(t, k, withFiles(d))
	r.named = plss.RightsFiles
	r.holding(k)
	l := r.line(0)
	r.firstPicture()
	act(t, d, l)
	t0 := time.Now()
	r.press()
	for !k.killed.Load() {
		if time.Since(t0) > letGoWait+500*time.Millisecond {
			t.Fatal("the worker still lives")
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(k.hang)
	close(d.slow)
	r.end(ExitPersonEnd)
}

// act: a delete is handed over to its process, which waits.
func act(t *testing.T, d *pcDisk, l *filesline.Line) uint64 {
	t.Helper()
	d.fs.Put(docs+`\gone.txt`, []byte("text"))
	res, es, err := l.List(xfer.KnownDocuments)
	word(t, "list", xfer.OK, res, err)
	id, err := l.Send(filesline.Act(xfer.KnownDocuments, filesline.Find(es, "gone.txt"), ""))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.inAct:
	case <-time.After(5 * time.Second):
		r, err := l.Ended(id, time.Second)
		t.Fatalf("the delete did not begin: %v %v", r, err)
	}
	return id
}

// The service ends during a delete. It gets its time, its answer still goes out, and no picture does.
func TestADeleteThatRunsAtTheEndIsAnswered(t *testing.T) {
	d := newDisk()
	d.slow = make(chan struct{})
	r := newTogether(t, nil, withFiles(d))
	l := r.filesWindow()
	r.firstPicture()
	id := act(t, d, l)
	r.press()
	time.Sleep(time.Second)
	select {
	case <-r.code:
		t.Fatal("the service did not wait for it")
	default:
	}
	n := r.frames()
	time.Sleep(500 * time.Millisecond)
	if m := r.frames(); m != n {
		t.Errorf("the picture goes on while the service waits: %d frames, then %d", n, m)
	}
	close(d.slow)
	res, err := l.Ended(id, 0)
	word(t, "the delete", xfer.OK, res, err)
	r.end(ExitPersonEnd)
	if _, there := d.fs.Get(docs + `\gone.txt`); there {
		t.Error("it is still there")
	}
}

// One that never ends is not known, and the service is gone within its whole limit.
func TestADeleteThatNeverEndsIsNotKnown(t *testing.T) {
	d := newDisk()
	d.slow = make(chan struct{})
	defer close(d.slow)
	r := newTogether(t, nil, withFiles(d))
	l := r.filesWindow()
	r.firstPicture()
	id := act(t, d, l)
	t0 := time.Now()
	r.press()
	res, err := l.Ended(id, 0)
	word(t, "the delete", xfer.HelperFailed, res, err) // after it was handed over: not known
	r.end(ExitPersonEnd)
	if took := time.Since(t0); took < filesWait-100*time.Millisecond || took > filesWait+goneWait+answerWait+time.Second {
		t.Errorf("it took %s", took)
	}
}

// What the token cannot do: no process of the person can be started (its token stays elevated). Files are
// refused, and the picture goes on.
func TestNoProcessNoFilesAndThePictureGoesOn(t *testing.T) {
	d := newDisk()
	d.refuse = errors.New("the token stays elevated")
	r := newTogether(t, nil, withFiles(d))
	l := r.filesWindow()
	r.firstPicture()
	res, _, err := l.List(xfer.KnownDocuments)
	word(t, "list", xfer.HelperFailed, res, err)
	res, err = l.Upload(xfer.KnownDownloads, "a.txt", []byte("text"))
	word(t, "upload", xfer.HelperFailed, res, err)
	goesOn(t, r)
	r.end(ExitPersonEnd)
}

// Windows does not say who is signed in when the service starts: no files for as long as it lives, also when
// somebody is there later, and the picture works.
func TestNobodyAtTheStartNoFiles(t *testing.T) {
	d := newDisk()
	d.person = ""
	r := newTogether(t, nil, withFiles(d))
	d.mu.Lock()
	d.person = xfer.MemSID
	d.mu.Unlock()
	l := r.filesWindow()
	res, _, err := l.List(xfer.KnownDocuments)
	word(t, "list", xfer.HelperFailed, res, err)
	if d.helpers != 0 || !strings.Contains(r.h.log(), "no files in this session") {
		t.Errorf("%d helpers\n%s", d.helpers, r.h.log())
	}
	goesOn(t, r)
	r.end(ExitPersonEnd)
}

// goesOn: frames still come; then End session is pressed.
func goesOn(t *testing.T, r *together) {
	t.Helper()
	n := r.frames()
	time.Sleep(700 * time.Millisecond)
	if m := r.frames(); m <= n {
		t.Errorf("the picture stands: %d frames, then %d", n, m)
	}
	r.press()
}

// frames: how many the worker sent.
func (r *together) frames() int64 { return r.h.sent.Load() }

// files_wide in the config, and nothing else, gives a session the full rights and files behind a locked screen.
func TestFilesWideIsTheConfigs(t *testing.T) {
	for _, wide := range []bool{false, true} {
		h := &fakeHost{files: &pcDisk{person: xfer.MemSID}}
		f, err := newFiles(h, Config{Session: 1, Support: 1, Files: true, FilesWide: wide}, func() (uint32, bool) { return 1, true }, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		if h.wide != wide || f.svc.WhileLocked != wide || (f.svc.StartActorFull != nil) != wide {
			t.Errorf("files_wide %v: %v %v %v", wide, h.wide, f.svc.WhileLocked, f.svc.StartActorFull != nil)
		}
	}
}
