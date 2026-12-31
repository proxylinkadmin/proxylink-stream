// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// AuthorityStandIn stands for the ProxyLink server in the tests (as the relay's
// authorise stand-in does for grants): the transfer rows, the
// limits, single-use tickets, the transfer and commit signatures, the audit
// rows, the part-file bookkeeping. In the product each method is one of the
// server's endpoints:
//
//	Request, Resume, Commit, DownloadHash: the web app (signed-in session, CSRF)
//	Authorize, Progress, Done:              internal endpoints ingest calls (with a shared secret)
//	MarkEnded:                              the server's end-of-session step
//
// Every field of a signature comes from ROWS, never from ingest.
type AuthorityStandIn struct {
	Priv ed25519.PrivateKey
	Now  func() time.Time
	// TeamDayCap: bytes per team per UTC day, both directions (for
	// example 20 GiB). Reserved at request by declared size,
	// corrected to bytes moved at the end.
	TeamDayCap uint64
	MaxRunning int // server-wide transfers at once (10)

	mu       sync.Mutex
	sessions map[[16]byte]*SessRow
	rows     map[uint64]*TransferRow
	tickets  map[string]ticket
	day      map[string]uint64 // team|date -> bytes
	next     uint64
	cleaning map[[16]byte][]uint64 // the rows of the last clean list sent to a session, in order
	Audit    []AuditRow
}

// TicketLife: a transfer ticket is good for this long (as the stream
// tickets); a row whose ticket was never presented then fails and gives its
// reservation back.
const TicketLife = 60 * time.Second

type ticket struct {
	row uint64
	at  time.Time
}

// SessRow: what the live_sessions row and the link say.
type SessRow struct {
	Device string
	Link   uint64
	User   string // the actor (a user id here; a share label for a guest)
	Team   string
	Rights grant.Rights
	Open   bool
}

type TransferRow struct {
	ID         uint64
	Session    [16]byte
	User, Team string
	Device     string
	Dir        byte
	Folder     string // the full path: on the row, never in audit text
	Name       string
	Size       uint64
	Offset     uint64
	ResumeOf   uint64
	Replace    bool
	Base       string // a batch's target folder: signed as Transfer.Base, "" = none
	State      string // requested, running, done, failed
	Result     string
	BytesDone  uint64
	SHA256     [32]byte
	PCWord     bool // the hash and result are the PC's word (a download), not the server's
	Created    time.Time
	Ended      time.Time
	Resumed    bool
	Cleaned    bool // the PC CONFIRMED the part gone (or never there): set from its answer, never when a list is sent
	Committed  bool // a commit signature was issued for this row
	ticketUsed bool
	// the day-cap reservation: how many bytes, on which team|date key
	// (corrected on THAT day's counter, once, by settleLocked)
	reserved uint64
	resDay   string
}

// AuditRow: words, never values (no path, no hash, no content).
type AuditRow struct {
	Event  string
	Actor  string
	Device string
	Name   string // quoted as text a person wrote (or a PC process: the name rules already refused what they must)
	Folder string // FolderWord: Downloads, Desktop, Documents, or the last part
	Size   uint64
	Words  string // "verified" / "the PC reported" / the closed reason
}

func (r AuditRow) String() string {
	return fmt.Sprintf("%s by %s on %s: %q in %s, %d bytes %s", r.Event, r.Actor, r.Device, r.Name, r.Folder, r.Size, r.Words)
}

var (
	ErrRefused = errors.New("xfer: refused")
)

func NewAuthority(priv ed25519.PrivateKey) *AuthorityStandIn {
	return &AuthorityStandIn{Priv: priv, TeamDayCap: 20 << 30, MaxRunning: 10,
		sessions: map[[16]byte]*SessRow{}, rows: map[uint64]*TransferRow{}, tickets: map[string]ticket{}, day: map[string]uint64{},
		cleaning: map[[16]byte][]uint64{}}
}

func (a *AuthorityStandIn) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// OpenSession: the stream token door minted a session row.
func (a *AuthorityStandIn) OpenSession(sid [16]byte, s SessRow) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Open = true
	a.sessions[sid] = &s
}

func (a *AuthorityStandIn) dayKey(team string) string {
	return team + "|" + a.now().UTC().Format("2006-01-02")
}

func (a *AuthorityStandIn) audit(ev string, r *TransferRow, words string) {
	a.Audit = append(a.Audit, AuditRow{Event: ev, Actor: r.User, Device: r.Device, Name: r.Name, Folder: FolderWord(r.Folder), Size: r.Size, Words: words})
}

func newTicket() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Request: POST .../stream/{session}/transfers. The rules, then a row, an
// audit row and a single-use ticket.
func (a *AuthorityStandIn) Request(sid [16]byte, user string, dir byte, folder, name string, size uint64, replace bool) (string, uint64, string) {
	return a.RequestIn(sid, user, dir, folder, name, size, replace, "")
}

// RequestIn: Request in a batch whose target folder is base (an upload
// or a make-folder, base a whole-component prefix of folder). The stand-in
// of the server's batch door, for the PC's tests only.
func (a *AuthorityStandIn) RequestIn(sid [16]byte, user string, dir byte, folder, name string, size uint64, replace bool, base string) (string, uint64, string) {
	if base != "" && (dir == Down || !baseOf(base, folder)) {
		return "", 0, "fields"
	}
	if dir == MakeFolder && CheckUploadFolder(below(folder, name)) != "" {
		return "", 0, CheckUploadFolder(below(folder, name))
	}
	t, id, why := a.request(sid, user, dir, folder, name, size, replace)
	if why == "" && base != "" {
		a.mu.Lock()
		a.rows[id].Base = base
		a.mu.Unlock()
	}
	return t, id, why
}

func (a *AuthorityStandIn) request(sid [16]byte, user string, dir byte, folder, name string, size uint64, replace bool) (string, uint64, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked()
	s := a.sessions[sid]
	_, _, clip := ClipFolder(folder)
	clip = clip && dir == Up
	switch {
	case s == nil || !s.Open || s.User != user:
		return "", 0, "no_session"
	case !FilesAllowed(s.Rights):
		return "", 0, "no_right"
	case dir != Up && dir != Down && dir != MakeFolder:
		return "", 0, "fields"
	case dir == MakeFolder && (size != 0 || replace || CheckFolderName(name) != ""):
		return "", 0, "fields"
	case clip && (replace || !s.Rights.Has(grant.ClipToPC) || CheckClipUpload(folder, name, size) != ""):
		return "", 0, "fields"
	case clip:
	case isCopied(Transfer{Dir: dir, Folder: folder}):
		if replace || !s.Rights.Has(grant.ClipFromPC) || CheckCopiedDownload(folder, name, size) != "" {
			return "", 0, "fields"
		}
	case dir == Up && CheckUploadFolder(folder) != "":
		return "", 0, CheckUploadFolder(folder)
	case CheckFolder(folder) != "":
		return "", 0, CheckFolder(folder)
	case dir == Up && CheckUploadName(name) != "":
		return "", 0, CheckUploadName(name)
	case CheckName(name) != "":
		return "", 0, CheckName(name)
	case size > MaxCap:
		return "", 0, "too_big"
	case dir == Down && replace:
		return "", 0, "fields"
	}
	if w := a.busyLocked(sid, dir); w != "" {
		return "", 0, w
	}
	k := a.dayKey(s.Team)
	if a.day[k]+size > a.TeamDayCap {
		return "", 0, "team_day_cap"
	}
	a.day[k] += size
	r := a.newRowLocked(sid, s, dir, folder, name, size, replace)
	r.reserved, r.resDay = size, k
	ev := "stream_file_upload_started"
	if dir == Down {
		ev = "stream_file_download_started"
	}
	if dir == MakeFolder {
		ev = "stream_folder_requested"
	}
	a.audit(ev, r, "")
	t := newTicket()
	a.tickets[t] = ticket{row: r.ID, at: a.now()}
	return t, r.ID, ""
}

// settleLocked: THE one correction of the day cap, on every move of a row
// to an end state: the reservation is taken back from the day it
// was made on (a transfer across UTC midnight too) and the bytes moved are
// counted there instead. Once per row.
func (a *AuthorityStandIn) settleLocked(r *TransferRow, moved uint64) {
	if r.resDay == "" {
		return
	}
	if a.day[r.resDay] >= r.reserved {
		a.day[r.resDay] -= r.reserved
	} else {
		a.day[r.resDay] = 0
	}
	if moved > r.reserved {
		moved = r.reserved
	}
	a.day[r.resDay] += moved
	r.reserved, r.resDay = 0, ""
}

// expireLocked: a ticket not presented within TicketLife frees its row
// (state failed, ticket_expired) and its reservation, so a request
// never started blocks neither one_at_a_time nor the day cap.
func (a *AuthorityStandIn) expireLocked() {
	now := a.now()
	for t, tk := range a.tickets {
		if now.Sub(tk.at) <= TicketLife {
			continue
		}
		delete(a.tickets, t)
		if r := a.rows[tk.row]; r != nil && r.State == "requested" && !r.ticketUsed {
			r.State, r.Result, r.Ended = "failed", "ticket_expired", now
			a.settleLocked(r, 0)
			a.audit("stream_file_failed", r, "ticket_expired")
		}
	}
}

func (a *AuthorityStandIn) busyLocked(sid [16]byte, dir byte) string {
	running := 0
	for _, r := range a.rows {
		if r.State == "requested" || r.State == "running" {
			running++
			if r.Session == sid && (r.Dir == Down) == (dir == Down) { // a make-folder takes the up slot
				return "one_at_a_time"
			}
		}
	}
	if running >= a.MaxRunning {
		return "server_busy"
	}
	return ""
}

func (a *AuthorityStandIn) newRowLocked(sid [16]byte, s *SessRow, dir byte, folder, name string, size uint64, replace bool) *TransferRow {
	a.next++
	r := &TransferRow{ID: a.next, Session: sid, User: s.User, Team: s.Team, Device: s.Device, Dir: dir, Folder: folder,
		Name: name, Size: size, Replace: replace, State: "requested", Created: a.now()}
	a.rows[r.ID] = r
	return r
}

// Resume: within 24 hours, the same person on the same device, the same
// name, folder and size, an upload that ended by a drop (never a revoke, an
// abort or a refusal), with bytes the PC acknowledged as written. The new
// transfer names the old one and the offset (signed).
func (a *AuthorityStandIn) Resume(sid [16]byte, user string, old uint64, size uint64) (string, uint64, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked()
	s := a.sessions[sid]
	o := a.rows[old]
	switch {
	case s == nil || !s.Open || s.User != user || !FilesAllowed(s.Rights):
		return "", 0, "no_session"
	case o == nil || o.User != user || o.Device != s.Device || o.Dir != Up:
		return "", 0, "not_resumable"
	case !resumable(o):
		return "", 0, "not_resumable"
	case o.Size != size:
		return "", 0, "size_differs"
	case a.now().Sub(o.Ended) > 24*time.Hour:
		return "", 0, "too_old"
	}
	if w := a.busyLocked(sid, Up); w != "" {
		return "", 0, w
	}
	k := a.dayKey(s.Team)
	if a.day[k]+size-o.BytesDone > a.TeamDayCap {
		return "", 0, "team_day_cap"
	}
	a.day[k] += size - o.BytesDone
	r := a.newRowLocked(sid, s, Up, o.Folder, o.Name, o.Size, o.Replace)
	r.Offset, r.ResumeOf, r.BytesDone = o.BytesDone, o.ID, o.BytesDone
	r.reserved, r.resDay = size-o.BytesDone, k
	o.Resumed = true
	a.audit("stream_file_upload_resumed", r, fmt.Sprintf("from byte %d", r.Offset))
	t := newTicket()
	a.tickets[t] = ticket{row: r.ID, at: a.now()}
	return t, r.ID, ""
}

func resumable(o *TransferRow) bool {
	return o.State == "failed" && o.Result == SessionEnded.String() && o.BytesDone > 0 && !o.Resumed && !o.Cleaned
}

// Authorize: ingest asks on loopback; the ticket is consumed atomically
// and the transfer signed from the row.
func (a *AuthorityStandIn) Authorize(ticket string) ([]byte, Transfer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked()
	tk, ok := a.tickets[ticket]
	delete(a.tickets, ticket)
	r := a.rows[tk.row]
	if !ok || r == nil || r.ticketUsed || r.State != "requested" {
		return nil, Transfer{}, ErrRefused
	}
	s := a.sessions[r.Session]
	if s == nil || !s.Open || !FilesAllowed(s.Rights) {
		return nil, Transfer{}, ErrRefused
	}
	r.ticketUsed, r.State = true, "running"
	t := Transfer{Device: s.Device, Link: s.Link, Session: r.Session, ID: r.ID, Dir: r.Dir, Folder: r.Folder, Name: r.Name,
		Size: r.Size, Cap: MaxCap, Offset: r.Offset, ResumeOf: r.ResumeOf, Replace: r.Replace, Base: uint16(len(r.Base))}
	if r.Dir == MakeFolder {
		t.Cap = 0
	}
	return t.Sign(a.Priv), t, nil
}

// Commit: the page posts the sha256 it computed as it read the file.
func (a *AuthorityStandIn) Commit(sid [16]byte, user string, id uint64, sha [32]byte, size uint64) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.rows[id]
	s := a.sessions[sid]
	if r == nil || s == nil || !s.Open || s.User != user || r.Session != sid || r.Dir != Up || r.State != "running" || r.Size != size {
		return nil, ErrRefused
	}
	r.SHA256, r.Committed = sha, true
	return Commit{Session: sid, ID: id, Size: size, SHA256: sha}.Sign(a.Priv), nil
}

func (a *AuthorityStandIn) Progress(id, bytes uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.rows[id]; r != nil && r.State == "running" && bytes <= r.Size && bytes >= r.BytesDone {
		r.BytesDone = bytes
	}
}

// Done: the end as ingest relays it. An upload that ends OK is "verified"
// only when a commit signature was issued for THIS row (the hash is
// the server's own, and the PC renamed only on it) and the service hashed every
// byte itself (a fresh upload); otherwise it is "the PC reported", as
// a download's hash and every refusal are. size is ingest's word: it
// is clamped to [Offset, Size].
func (a *AuthorityStandIn) Done(id uint64, res Result, size uint64, sha [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.rows[id]
	if r == nil || r.State != "running" {
		return
	}
	r.Ended = a.now()
	size = min(max(size, r.Offset), r.Size)
	moved := size - r.Offset
	if res != OK {
		moved = r.BytesDone - r.Offset
	}
	a.settleLocked(r, moved)
	if r.Dir == MakeFolder && (res == OK || res == Exists) {
		r.State, r.Result, r.PCWord = "done", res.String(), true
		a.audit("stream_folder_made", r, res.String()+" (the PC reported)")
		return
	}
	if res == OK {
		r.State, r.Result, r.BytesDone = "done", "ok", size
		if r.Dir == Up {
			if r.Committed && r.Offset == 0 {
				a.audit("stream_file_uploaded", r, "verified")
			} else {
				r.PCWord = true
				a.audit("stream_file_uploaded", r, "the PC reported")
			}
		} else {
			r.SHA256, r.PCWord = sha, true
			a.audit("stream_file_downloaded", r, "the PC reported")
		}
		return
	}
	r.State, r.Result = "failed", res.String()
	a.audit("stream_file_failed", r, res.String()+" (the PC reported)")
}

// MarkEnded: the session's row is closed (Rule 2): a transfer
// still running fails in the same step, never left reading as nothing.
// revoked: the reason was a revoke, so nothing is resumable.
func (a *AuthorityStandIn) MarkEnded(sid [16]byte, revoked bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.sessions[sid]; s != nil {
		s.Open = false
	}
	for _, r := range a.rows {
		if revoked && r.Session == sid && r.State == "failed" && r.Result == SessionEnded.String() {
			r.Result = "revoked" // a revoke means stop: never resumable
		}
		if r.Session == sid && (r.State == "running" || r.State == "requested") {
			r.State, r.Ended = "failed", a.now()
			r.Result = SessionEnded.String()
			if revoked {
				r.Result = "revoked"
			}
			a.settleLocked(r, r.BytesDone-min(r.BytesDone, r.Offset))
			a.audit("stream_file_failed", r, r.Result)
		}
	}
}

// DownloadHash: the page fetches the PC's hash from the app host before it
// says "done", never from the edge.
func (a *AuthorityStandIn) DownloadHash(sid [16]byte, user string, id uint64) ([32]byte, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.rows[id]
	if r == nil || r.Session != sid || r.User != user || r.Dir != Down || r.State != "done" {
		return [32]byte{}, false
	}
	return r.SHA256, true
}

// CleanFor: every part of this device and user that the PC has not
// confirmed deleted: an upload that reached the PC and failed for
// any reason (revoked, aborted, helper_failed, differs ...), and a drop once
// it is more than 24 hours old and was never resumed. NOT listed: a part
// whose name a row may still use (requested, running, or a drop still
// resumable): the clean must never delete a part a transfer holds or may
// continue. Cleaned is set only from the PC's answer (Cleaned).
func (a *AuthorityStandIn) CleanFor(sid [16]byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked()
	s := a.sessions[sid]
	if s == nil {
		return nil
	}
	now := a.now()
	key := func(r *TransferRow) string {
		return r.Device + "|" + strings.ToLower(r.Folder) + "|" + strings.ToLower(r.Name)
	}
	inUse := map[string]bool{}
	for _, r := range a.rows {
		if r.Dir == Up && (r.State == "requested" || r.State == "running" || resumable(r) && now.Sub(r.Ended) <= 24*time.Hour) {
			inUse[key(r)] = true
		}
	}
	c := Clean{Device: s.Device, Session: sid}
	var ids []uint64
	seen := map[string]bool{}
	for _, r := range a.rowsInOrder() {
		if r.Device != s.Device || r.User != s.User || !a.mayHoldPart(r, now) || inUse[key(r)] || seen[key(r)] || len(c.Parts) >= MaxClean {
			continue
		}
		seen[key(r)] = true
		c.Parts = append(c.Parts, Part{Folder: r.Folder, Name: r.Name})
		ids = append(ids, r.ID)
	}
	a.cleaning[sid] = ids
	return c.Sign(a.Priv)
}

// mayHoldPart: an upload row whose part may still be on the PC.
func (a *AuthorityStandIn) mayHoldPart(r *TransferRow, now time.Time) bool {
	if r.Dir != Up || r.Cleaned || r.Resumed || !r.ticketUsed || r.State != "failed" {
		return false
	}
	// Refused as a network path at the open: the helper made no part
	// (it refuses before any create), and listing it would only send the
	// helper back to that folder at every session start
	if r.Result == NetworkPath.String() {
		return false
	}
	if resumable(r) {
		return now.Sub(r.Ended) > 24*time.Hour
	}
	return true
}

func (a *AuthorityStandIn) rowsInOrder() []*TransferRow {
	out := make([]*TransferRow, 0, len(a.rows))
	for _, r := range a.rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Cleaned: the PC's answer to the last clean list of this session, one
// result per listed part in order (ingest relays the fixed layout). A part
// the helper deleted (ok) or did not find (not_found) is confirmed gone, and
// one whose folder now leads to another computer (network_path: refused
// without opening it; the helper never writes a part there, so nothing of
// ours can be found through it); any other answer leaves the row on the next
// list. A count that does not
// match the list sent changes nothing.
func (a *AuthorityStandIn) Cleaned(sid [16]byte, res []Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ids := a.cleaning[sid]
	if len(ids) == 0 || len(res) != len(ids) {
		return
	}
	delete(a.cleaning, sid)
	for i, id := range ids {
		if r := a.rows[id]; r != nil && (res[i] == OK || res[i] == NotFound || res[i] == NetworkPath) {
			r.Cleaned = true
		}
	}
}

// Row returns a copy of a row (assertions).
func (a *AuthorityStandIn) Row(id uint64) TransferRow {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.rows[id]; r != nil {
		return *r
	}
	return TransferRow{}
}

// TeamDay: bytes counted for a team today.
func (a *AuthorityStandIn) TeamDay(team string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.day[a.dayKey(team)]
}

// AuditText: every audit row as the log would print it (assertions sweep it).
func (a *AuthorityStandIn) AuditText() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var b strings.Builder
	for _, r := range a.Audit {
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	return b.String()
}
