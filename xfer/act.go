// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// A signed Rename or Delete, done. `streamer.exe files-action`: the SERVICE starts it
// with the signed-in user's plain token in a job that ends everything with it,
// it takes ONE request on stdin, gives ONE answer on stdout and ends. It does
// everything itself: the walk to the folder, the place, the comparison, the
// size check, the act and the look afterwards. Nothing is handed to it
// as already checked.
//
// It is also the HOLDER of a delete to the bin: it keeps the handles
// while a second process, `streamer.exe files-recycle`, does the one call to the
// shell. Only that second process is ever ended early.
//
// Every decision is in this file and none in the Windows one, so the tests hold
// them on any system with MemFS.

const (
	// recycleMax: how long the process that calls the shell may take.
	recycleMax = 15 * time.Second
	// recycleBy: from the start of this process; what is left up to ActionRunMax
	// is for waiting for the caller's real end and for asking the handle.
	recycleBy = 23 * time.Second
	// recycleMin: with less than this left the shell is not asked at all.
	recycleMin = time.Second
	// goneWithin: how long a permanent delete looks whether the item is gone, and
	// how often: a virus scanner or the search indexer may hold it for a moment.
	goneWithin = 2 * time.Second
	goneEvery  = 100 * time.Millisecond
	// windowEvery: how often the holder looks whether Windows asks somebody. Such a
	// window can take the keyboard, and an Enter meant for another program could
	// answer it.
	windowEvery = 25 * time.Millisecond
)

// The HRESULTs the answer table reads (rule 13). None of them proves that
// an item is in the bin.
const (
	hrAbort        = 0x80004004 // E_ABORT: our veto
	hrSharing      = 0x80270027 // COPYENGINE_E_SHARING_VIOLATION_SRC
	hrSharingIn    = 0x80270028 // COPYENGINE_E_SHARING_VIOLATION_DEST: a file in the folder is open
	hrAccessDenied = 0x80270021 // COPYENGINE_E_ACCESS_DENIED_SRC
)

// RecycleVerb: the verb of the second process.
const RecycleVerb = "files-recycle"

// notReached: the second process's exit code when it did not get as far as the
// shell's own answer. No HRESULT, so it proves nothing.
const notReached = 3

// ActFS is what an action needs from the platform beside the helper's FS.
type ActFS interface {
	FS
	// OpenAct: OpenDir's walk. hold: the folder's own handle does not share
	// delete, so nobody moves the folder while the shell works by path.
	OpenAct(path string, hold bool) (ActDir, error)
	// OwnSID: the user of this process's own token.
	OwnSID() (string, error)
	// Bin: this user's bin for the volume the item is on, read anew each time.
	Bin(item string) (BinState, error)
	// Recycle runs the second process on the path and returns when it has really
	// ended, or says that it has not. mark: the held item's (ItemInfo.Mark); that
	// process calls the shell only when the path, read as the shell reads it, leads
	// to the item with this mark.
	Recycle(item, mark string, limit time.Duration) CallerEnd
}

// ItemUse: what an item is opened for.
type ItemUse byte

const (
	UseChange ItemUse = iota // rename or erase by this handle: delete access
	UseHold                  // held while the shell moves it: read access
	UseErase                 // UseChange, and a folder may be listed too
)

// ActDir: a folder an action works in.
type ActDir interface {
	Dir
	// OpenItem: the entry name, relative to the handle, never followed, shared
	// for read and delete but not for write. Another program that writes it:
	// ErrInUse. folder: it was signed as one, so this handle may list it.
	OpenItem(name string, use ItemUse, folder bool) (Item, error)
	// Look: what is under the name now, by its attributes only, never followed.
	// ErrNotFound only when nothing is.
	Look(name string) (Look, error)
}

type Look struct {
	RealName  string
	High, Low uint32
}

// Item: the item by ONE handle, from the comparison to the look afterwards.
type Item interface {
	Info() (ItemInfo, error)
	Path() (string, error)  // the handle's final path, now
	Pending() (bool, error) // marked for deletion
	// Empty: a folder: nothing in it, hidden entries counted. False too when Windows
	// does not have its list on this PC (a cloud folder nobody has opened yet).
	Empty() (bool, error)
	// Rename to a bare name in the folder the item was opened in, never replacing.
	Rename(to string) error
	Erase() error // for good, by this handle; ErrNotEmpty for a full folder
	Close()
}

type ItemInfo struct {
	Folder, Link  bool
	Volume        uint32 // the volume's serial number
	High, Low     uint32
	Size, Written uint64
}

// Mark names the item for the second process: the volume and the raw file id, also
// where ItemFileID says 0. Two opens of one item a moment apart give the same.
func (i ItemInfo) Mark() string { return fmt.Sprintf("%08x-%08x-%08x", i.Volume, i.High, i.Low) }

// readAsWritten: Windows takes the text p for exactly the path it is. Given as text,
// a path loses a dot at the end of any part and a space at the very end, and a
// device's name is the device: "C:\new.\a.txt" is read as "C:\new\a.txt", another file. By handle such items are reached all the same.
func readAsWritten(p string) bool {
	if len(p) < 4 || p[1:3] != `:\` {
		return false
	}
	for _, c := range strings.Split(p[3:], `\`) {
		if c == "" || strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") || strings.ContainsAny(c, "/:") || reserved(c) {
			return false
		}
	}
	return true
}

// BinState: where the item would go, and what fits there.
type BinState struct {
	Root   string // the item's volume, "C:\" (or the folder it is mounted in)
	Fixed  bool   // a local fixed disk
	Off    bool   // NukeOnDelete or NoRecycleFiles
	HasMax bool
	MaxMB  uint64 // MaxCapacity, when there is one
	Total  uint64 // the volume's size
	// Folders: known folders with bin settings of their own (from memory;
	// our tests look). At puts those the item is in into Off and most.
	Folders []BinFolder
	most    *uint64 // the smallest MaxCapacity of them, in MB
}

type BinFolder struct {
	Path   string // where it really is; "" when nobody knows
	Off    bool
	HasMax bool
	MaxMB  uint64
}

// At: the settings for this item. The stricter one counts, and a folder nobody can
// find counts for every item.
func (b BinState) At(item string) BinState {
	for _, f := range b.Folders {
		if f.Path != "" && !under(item, f.Path) {
			continue
		}
		b.Off = b.Off || f.Off
		if mb := f.MaxMB; f.HasMax && (b.most == nil || mb < *b.most) {
			b.most = &mb
		}
	}
	return b
}

// Limit: what the bin takes, in bytes; ok false: it cannot be found out. With no
// MaxCapacity it is 10 % of the first 40 GB and 5 % of the rest, in whole MB.
func (b BinState) Limit() (limit uint64, ok bool) {
	if limit, ok = b.volumeLimit(); ok && b.most != nil && *b.most < limit>>20 {
		limit = *b.most << 20
	}
	return limit, ok
}

func (b BinState) volumeLimit() (limit uint64, ok bool) {
	if b.HasMax {
		if b.MaxMB > 1<<43 {
			return 0, false
		}
		return b.MaxMB << 20, true
	}
	if b.Total == 0 {
		return 0, false
	}
	const first = 40 << 30
	limit = min(b.Total, first) / 10
	if b.Total > first {
		limit += (b.Total - first) / 20
	}
	return limit >> 20 << 20, true
}

// CallerEnd: how the second process ended.
type CallerEnd struct {
	Gone   bool   // it has really ended; without this nothing else counts
	Asked  bool   // it showed a window and was ended
	Killed bool   // it was ended by us, so Code is ours
	Code   uint32 // what the shell returned
}

// actRequest: 'Z' (wire.go).
func actRequest(t Transfer, listed uint32) []byte {
	b := []byte{t.Dir, t.Flags, t.Kind}
	b = binary.BigEndian.AppendUint64(b, t.ItemSize)
	b = binary.BigEndian.AppendUint64(b, t.ItemWritten)
	b = binary.BigEndian.AppendUint64(b, t.ItemID)
	b = binary.BigEndian.AppendUint32(b, listed)
	return appendStr(appendStr(appendStr(b, t.NewName), t.Folder), t.Name)
}

func parseActRequest(p []byte) (t Transfer, listed uint32, ok bool) {
	r := &reader{b: p}
	t = Transfer{Dir: r.u8(), Flags: r.u8(), Kind: r.u8(), ItemSize: r.u64(), ItemWritten: r.u64(), ItemID: r.u64()}
	listed = r.u32()
	t.NewName, t.Folder, t.Name = str(r), str(r), str(r)
	return t, listed, !r.bad && len(r.b) == 0
}

// ServeAction is the whole life of `streamer.exe files-action`.
func ServeAction(r io.Reader, w io.Writer, fs ActFS) error {
	began := time.Now()
	typ, p, err := readPipe(r, MaxPipe)
	if err != nil {
		return err
	}
	if typ != HAct || len(p) < 4 {
		return ErrPipe
	}
	res := HelperFailed
	if t, listed, ok := parseActRequest(p[4:]); ok {
		res = Act(fs, t, listed, began)
	}
	return writePipe(w, TAnswer, append(append([]byte{}, p[:4]...), byte(res)))
}

// serviceSIDs: SYSTEM and the two service accounts. A delete by one of them
// lands in a bin the user never sees.
var serviceSIDs = map[string]bool{"S-1-5-18": true, "S-1-5-19": true, "S-1-5-20": true}

type actor struct {
	helperState
	fs     ActFS
	t      Transfer
	listed uint32
	began  time.Time
}

// Act does the one action and says what became of it. Every word it says is one
// ActionWordWhen allows after the start. listed: the volume (Dir.Volume) the item's
// folder was on when this session last listed it, 0 when it did not.
func Act(fs ActFS, t Transfer, listed uint32, began time.Time) Result {
	sid, err := fs.OwnSID()
	if err != nil || sid == "" || serviceSIDs[sid] {
		return HelperFailed
	}
	if !isAct(t.Dir) || t.ActionRule() != "" {
		return Fields
	}
	if r := refusedHere(t); r != OK {
		return r
	}
	a := &actor{helperState: helperState{fs: fs}, fs: fs, t: t, listed: listed, began: began}
	toBin := t.Dir == Delete && t.Flags&FlagPermanent == 0
	d, res := a.resolveWith(t.Folder, mustOpen(func(p string) (Dir, error) {
		d, err := fs.OpenAct(p, toBin)
		if err != nil {
			return nil, err
		}
		return d, nil
	}))
	if res != OK {
		return res
	}
	defer d.Close()
	dir := d.(ActDir) // OpenAct's
	folder, err := dir.FinalPath()
	if err != nil {
		return HelperFailed
	}
	if r := a.uploadPlace(folder); r != OK {
		return r
	}
	use := UseChange
	switch {
	case toBin:
		use = UseHold
	case t.Dir == Delete:
		use = UseErase
	}
	it, err := dir.OpenItem(t.Name, use, t.Kind == KindFolder)
	if err != nil {
		return mapErr(err) // 32: in_use, and stop (rules 6 and 20)
	}
	defer it.Close()
	old := joinFinal(folder, t.Name)
	if r := a.compare(dir, it, old); r != OK {
		return r
	}
	if r := a.maySteer(dir, t.Folder, t.Name, false); r != OK {
		return r
	}
	if t.Kind == KindFolder {
		if r := a.protected(old); r != OK {
			return r
		}
	}
	switch {
	case t.Dir == Rename:
		return a.rename(dir, it, folder)
	case toBin:
		return a.recycle(dir, it, old, sid)
	}
	if supportRules {
		return Fields // refused above; here so that this program has no delete for good at all
	}
	return a.erase(dir, it)
}

// compare: the item held is the one that was listed and signed. The
// name is the real one, byte for byte: an 8.3 name or other capitals are another
// name.
func (a *actor) compare(d ActDir, it Item, old string) Result {
	i, err := it.Info()
	if err != nil {
		return HelperFailed
	}
	if i.Link {
		if i.Folder {
			return FolderIsALink
		}
		return Denied
	}
	p, err := it.Path()
	if err != nil {
		return HelperFailed
	}
	if p != old || i.Folder != (a.t.Kind == KindFolder) || ItemFileID(d.FileSystem(), i.High, i.Low) != a.t.ItemID {
		return NotAsListed
	}
	if !i.Folder && (i.Size != a.t.ItemSize || i.Written != a.t.ItemWritten) {
		return NotAsListed
	}
	// A copy on another volume passes all of the above: a second USB stick with the same
	// files, under the same letter. On NTFS too: two disks that were filled the same way
	// have the same file ids. So the volume must be the one that was
	// listed. Without an id it must also be known: this session listed the folder, and the
	// volume has a serial number.
	if v := d.Volume(); v != a.listed && (a.listed != 0 || a.t.ItemID == 0) || v == 0 && a.t.ItemID == 0 {
		return NotAsListed
	}
	return OK
}

// protected: the folder p is not, and does not contain, a folder that
// has a meaning to Windows or to this product: as the known folders are named
// and as they resolve, since one can lie inside another.
func (a *actor) protected(p string) Result {
	for _, s := range a.fs.Startup() {
		if under(p, s) || under(s, p) {
			return StartupFolder
		}
	}
	roots := a.appData()
	for _, w := range []string{KnownDownloads, KnownDesktop, KnownDocuments, knownProfile} {
		if r, err := a.fs.Known(w); err == nil {
			roots = append(roots, r)
		}
		r := a.resolvedKnown(w)
		roots = append(roots, r)
		if w == KnownDocuments && r != "" {
			roots = append(roots, a.powerShell(r)...)
		}
	}
	for _, r := range roots {
		if r != "" && under(r, p) {
			return UploadPlace
		}
	}
	if r := a.holdsRunPlace(p); r != OK {
		return r
	}
	if r := a.holdsOurs(p); r != OK {
		return r
	}
	return a.uploadPlace(p)
}

func (a *actor) rename(d ActDir, it Item, folder string) Result {
	t := a.t
	want := joinFinal(folder, t.NewName)
	// the new name on the RESOLVED path, before anything
	most := MaxFilePathUnits
	if t.Kind == KindFolder {
		most = MaxFolderPathUnits
		if r := a.protected(want); r != OK {
			return r
		}
	}
	if a.badFinal(want, true) {
		return StartupFolder
	}
	if tooLong(want, most) {
		return PathTooLong
	}
	// A look for the WORD only; that a taken name is never replaced is Windows'
	// own answer to the rename below.
	switch l, err := d.Look(t.NewName); {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return mapErr(err)
	case l.RealName == t.Name && sameName(t.NewName, t.Name): // the item itself: only capitals change
	case l.RealName != t.Name && !sameName(l.RealName, t.NewName):
		return ExistsUnderAnotherName // the 8.3 name of another item
	default:
		return Exists
	}
	switch err := it.Rename(t.NewName); {
	case err == nil:
	case errors.Is(err, ErrExists):
		return Exists
	case errors.Is(err, ErrDenied):
		return Denied
	default:
		return HelperFailed
	}
	if p, err := it.Path(); err != nil || p != want {
		return HelperFailed
	}
	return OK
}

// erase: for good, by the handle. The delete itself judges whether a
// folder is empty. A look before it all the same: a cloud folder nobody has opened
// on this PC is empty for the file system, and its delete would take everything in
// it from the cloud. Looking inside makes Windows fetch its list.
func (a *actor) erase(d ActDir, it Item) Result {
	if a.t.Kind == KindFolder {
		switch empty, err := it.Empty(); {
		case err != nil:
			return HelperFailed
		case !empty:
			return FolderNotEmpty
		}
	}
	switch err := it.Erase(); {
	case err == nil:
	case errors.Is(err, ErrNotEmpty):
		return FolderNotEmpty
	case errors.Is(err, ErrDenied):
		return Denied
	default:
		return HelperFailed
	}
	it.Close() // only now can it go
	for closed := time.Now(); ; time.Sleep(goneEvery) {
		if a.gone(d) {
			return OK
		}
		if time.Since(closed) >= goneWithin {
			return HelperFailed
		}
	}
}

// gone: the name finds nothing, or another item. One that waits to be deleted is
// not gone: it cannot be opened, and is still there.
func (a *actor) gone(d ActDir) bool {
	l, err := d.Look(a.t.Name)
	if err != nil {
		return errors.Is(err, ErrNotFound)
	}
	id := ItemFileID(d.FileSystem(), l.High, l.Low)
	return id != 0 && a.t.ItemID != 0 && id != a.t.ItemID
}

// recycle: rules 8 to 15.
func (a *actor) recycle(d ActDir, it Item, old, sid string) Result {
	full := false
	if a.t.Kind == KindFolder {
		empty, err := it.Empty()
		switch {
		case err != nil:
			return HelperFailed
		case !empty && a.t.Flags&FlagWhole == 0:
			return FolderNotEmpty
		}
		full = !empty
	}
	if !readAsWritten(old) {
		return NoRecycleBin // the shell would take another item for it, or none
	}
	if tooLong(old, MaxFilePathUnits) { // before Bin, which asks Windows by the path too
		return PathTooLong // the shell takes a path, and not such a one
	}
	b, err := a.fs.Bin(old)
	if b = b.At(old); err != nil || !b.Fixed || b.Off || b.Root == "" {
		return NoRecycleBin
	}
	limit, ok := b.Limit()
	if !ok {
		return NoRecycleBin
	}
	// THE lock that protects the file: Windows destroys what is over the
	// limit and says "recycle" of it all the same.
	if a.t.Kind == KindFile && a.t.ItemSize >= limit {
		return TooBigForBin
	}
	var before treeSum
	if full {
		var r Result
		if before, r = a.sum(d, time.Now().Add(countMax)); r != OK {
			return r
		}
		if before.bytes >= limit {
			return TooBigForBin
		}
		if p, err := it.Path(); err != nil || p != old {
			return NotAsListed // moved meanwhile: another folder may have been counted
		}
	}
	i, err := it.Info()
	if err != nil {
		return HelperFailed
	}
	if r := a.steered(old); r != OK {
		return r
	}
	left := min(recycleMax, recycleBy-time.Since(a.began))
	if left < recycleMin {
		return HelperFailed
	}
	end := a.fs.Recycle(old, i.Mark(), left)
	if !end.Gone {
		return HelperFailed // it may still be at it
	}
	// the handle, always, whatever the shell said
	pending, err := it.Pending()
	if err != nil {
		return HelperFailed
	}
	if pending {
		return DeletedNotInBin
	}
	p, err := it.Path()
	if err != nil {
		return HelperFailed
	}
	r := binAnswer(end, p, old, b.Root, sid)
	if full && r != OK && p == old {
		return a.stillWhole(d, before, r)
	}
	shared := r != OK && inSharedBin(p, b.Root, d.FileSystem())
	if shared {
		r = OK
	}
	if r == OK && (end.Killed || shared) && !a.restorable(p) {
		return HelperFailed
	}
	return r
}

// restorable: the bin has its note of the item at p ("$R..."): the file "$I..."
// beside it, with something in it. Without the note the bin neither shows nor
// restores the item, and a caller we ended may not have written it.
func (a *actor) restorable(p string) bool {
	d, err := a.fs.OpenDir(parentOf(p))
	if err != nil {
		return false
	}
	defer d.Close()
	i, err := d.ReadItem("$I" + lastPart(p)[2:])
	return err == nil && !i.Folder && !i.Link && i.Size > 0
}

// binAnswer: the table for an item that is not marked for deletion; now is
// its handle's path after the caller ended.
func binAnswer(end CallerEnd, now, old, root, sid string) Result {
	switch {
	case inOwnBin(now, root, sid):
		return OK
	case now != old:
		return HelperFailed
	case end.Asked:
		return NoRecycleBin
	case end.Killed:
		return HelperFailed
	}
	switch end.Code {
	case hrSharing, hrSharingIn:
		return InUse
	case hrAccessDenied:
		return Denied
	case hrAbort:
		return NoRecycleBin
	}
	return HelperFailed
}

// inOwnBin: p is <root>$Recycle.Bin\<sid>\$R..., each part compared
// whole.
func inOwnBin(p, root, sid string) bool {
	c := belowBin(p, root)
	return sid != "" && len(c) == 2 && strings.EqualFold(c[0], sid) && binned(c[1])
}

// inSharedBin: p is <root>$Recycle.Bin\$R...: on exFAT and FAT32, which
// know no owners, the disk has one bin for everybody. On NTFS
// and ReFS this is no proof.
func inSharedBin(p, root, fs string) bool {
	c := belowBin(p, root)
	return fs != "NTFS" && fs != "ReFS" && fs != "unknown" && len(c) == 1 && binned(c[0])
}

// binFolder: the folder of a volume's root that holds its Recycle Bin.
const binFolder = "$Recycle.Bin"

// belowBin: the parts of p below <root>$Recycle.Bin; nil when it is not there.
func belowBin(p, root string) []string {
	root = strings.TrimRight(root, `\`) + `\`
	if len(root) < 3 || len(p) <= len(root) || !strings.EqualFold(p[:len(root)], root) {
		return nil
	}
	c := strings.Split(p[len(root):], `\`)
	if !strings.EqualFold(c[0], binFolder) {
		return nil
	}
	return c[1:]
}

// binned: the name the bin gives an item, "$R...".
func binned(n string) bool { return len(n) > 2 && strings.EqualFold(n[:2], "$R") }
