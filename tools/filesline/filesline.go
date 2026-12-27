// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

// Package filesline is our server's end of ONE files connection, with the part of the server that signs its
// transfers: for tests only. Nothing a PC runs imports it.
package filesline

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/proxylinkadmin/proxylink-stream/xfer"
)

// Line speaks for one window. The methods are for one caller at a time, but for Send and Ended.
type Line struct {
	conn    xfer.FileConn
	session [16]byte
	device  string
	sign    ed25519.PrivateKey // the grant key
	input   []byte             // the window's input key: listings are asked for with it
	Wait    time.Duration      // for an answer; 0 = 30 s

	mu    sync.Mutex
	next  uint64
	seq   uint64
	marks map[uint64]chan mark
	lists map[uint64]chan mark
	down  map[uint64][]byte
	gone  chan struct{}
}

type mark struct {
	end bool
	r   xfer.Result
	b   []byte
}

// ErrGone: the connection ended before the answer came.
var ErrGone = errors.New("the files connection ended")

// Entry is one line of a listing.
type Entry struct {
	N, W, I string
	T       string // of a drive: its kind
	D       bool
	S       uint64
}

// New names the session to the PC and gives it a rate that never slows anything here. first: the first id
// it signs; a second connection of the same window goes on behind the first one's.
func New(conn xfer.FileConn, session [16]byte, device string, sign ed25519.PrivateKey, input []byte, first uint64) (*Line, error) {
	l := &Line{conn: conn, session: session, device: device, sign: sign, input: input, next: first, seq: first,
		marks: map[uint64]chan mark{}, lists: map[uint64]chan mark{}, down: map[uint64][]byte{}, gone: make(chan struct{})}
	if err := conn.Write(xfer.FHello, session[:]); err != nil {
		return nil, err
	}
	go l.read()
	go func() { // the PC gives up a connection that says nothing for 30 s
		for conn.Write(xfer.FRate, binary.BigEndian.AppendUint32(nil, 800_000_000)) == nil {
			select {
			case <-l.gone:
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
	return l, nil
}

func (l *Line) Close()                { l.conn.Close() }
func (l *Line) Gone() <-chan struct{} { return l.gone }

func (l *Line) read() {
	defer close(l.gone)
	defer l.conn.Close()
	give := func(m map[uint64]chan mark, id uint64, k mark) {
		l.mu.Lock()
		c := m[id]
		l.mu.Unlock()
		if c != nil {
			select {
			case c <- k:
			default:
			}
		}
	}
	for {
		typ, p, err := l.conn.Read()
		if err != nil {
			return
		}
		if len(p) < 9 {
			continue
		}
		id := binary.BigEndian.Uint64(p)
		switch typ {
		case xfer.FAck:
			if len(p) == 16 && binary.BigEndian.Uint64(p[8:]) == 0 { // opened; how far it was written is not looked at
				give(l.marks, id, mark{})
			}
		case xfer.FEnd:
			give(l.marks, id, mark{end: true, r: xfer.Result(p[8])})
		case xfer.FDown:
			l.mu.Lock()
			l.down[id] = append(l.down[id], p[16:]...)
			n := len(l.down[id])
			l.mu.Unlock()
			_ = l.conn.Write(xfer.FWindow, binary.BigEndian.AppendUint64(append([]byte(nil), p[:8]...), uint64(n)))
		case xfer.FListing:
			l.mu.Lock()
			l.down[1<<63|id] = append(l.down[1<<63|id], p[10:]...)
			b := l.down[1<<63|id]
			l.mu.Unlock()
			if p[9] == 0 {
				give(l.lists, id, mark{end: true, r: xfer.Result(p[8]), b: b})
			}
		}
	}
}

func (l *Line) await(c chan mark, wait time.Duration) (mark, error) {
	if wait == 0 {
		if wait = l.Wait; wait == 0 {
			wait = 30 * time.Second
		}
	}
	select {
	case m := <-c:
		return m, nil
	case <-l.gone:
		select {
		case m := <-c:
			return m, nil
		default:
			return mark{}, ErrGone
		}
	case <-time.After(wait):
		return mark{}, errors.New("no answer")
	}
}

// Send signs t for this window and hands it to the PC.
func (l *Line) Send(t xfer.Transfer) (id uint64, err error) {
	l.mu.Lock()
	l.next++
	id = l.next
	l.marks[id] = make(chan mark, 4)
	l.mu.Unlock()
	t.Device, t.Session, t.ID = l.device, l.session, id // a support window's link is 0
	if t.Dir == xfer.Up || t.Dir == xfer.Down {
		t.Cap = xfer.MaxCap
	}
	return id, l.conn.Write(xfer.FTransfer, t.Sign(l.sign))
}

// Ended waits for the PC's last word about the transfer id. wait 0: as long as for any answer.
func (l *Line) Ended(id uint64, wait time.Duration) (xfer.Result, error) {
	l.mu.Lock()
	c := l.marks[id]
	l.mu.Unlock()
	for {
		m, err := l.await(c, wait)
		if err != nil || m.end {
			return m.r, err
		}
	}
}

// Do: a transfer that moves no bytes (a new folder, a rename, a delete), to its end.
func (l *Line) Do(t xfer.Transfer) (xfer.Result, error) {
	id, err := l.Send(t)
	if err != nil {
		return 0, err
	}
	return l.Ended(id, 0)
}

// Begin opens an upload. ok: the PC takes its bytes.
func (l *Line) Begin(folder, name string, size int) (uint64, xfer.Result, error) {
	id, err := l.Send(xfer.Transfer{Dir: xfer.Up, Folder: folder, Name: name, Size: uint64(size)})
	if err != nil {
		return id, 0, err
	}
	l.mu.Lock()
	c := l.marks[id]
	l.mu.Unlock()
	m, err := l.await(c, 0)
	return id, m.r, err
}

// Data sends bytes of an open upload.
func (l *Line) Data(id uint64, off int, b []byte) error {
	for i := 0; i < len(b); i += xfer.DataMsg {
		p := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), uint64(off+i))
		if err := l.conn.Write(xfer.FData, append(p, b[i:min(i+xfer.DataMsg, len(b))]...)); err != nil {
			return err
		}
	}
	return nil
}

func (l *Line) Upload(folder, name string, b []byte) (xfer.Result, error) {
	id, r, err := l.Begin(folder, name, len(b))
	if err != nil || r != xfer.OK {
		return r, err
	}
	if err := l.Data(id, 0, b); err != nil {
		return 0, err
	}
	c := xfer.Commit{Session: l.session, ID: id, Size: uint64(len(b)), SHA256: sha256.Sum256(b)}
	if err := l.conn.Write(xfer.FCommit, c.Sign(l.sign)); err != nil {
		return 0, err
	}
	return l.Ended(id, 0)
}

func (l *Line) Download(folder, name string, size int) (xfer.Result, []byte, error) {
	id, err := l.Send(xfer.Transfer{Dir: xfer.Down, Folder: folder, Name: name, Size: uint64(size)})
	if err != nil {
		return 0, nil, err
	}
	r, err := l.Ended(id, 0)
	l.mu.Lock()
	defer l.mu.Unlock()
	return r, l.down[id], err
}

func (l *Line) List(folder string) (xfer.Result, []Entry, error) {
	l.mu.Lock()
	l.seq++
	seq := l.seq
	c := make(chan mark, 1)
	l.lists[seq] = c
	l.mu.Unlock()
	p := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint64(nil, seq), uint16(len(folder)))
	p = append(append(p, folder...), xfer.ListTag(l.input, l.session, seq, folder)...)
	if err := l.conn.Write(xfer.FList, p); err != nil {
		return 0, nil, err
	}
	m, err := l.await(c, 0)
	if err != nil || m.r != xfer.OK {
		return m.r, nil, err
	}
	var d struct{ E []Entry }
	err = json.Unmarshal(m.b, &d)
	return m.r, d.E, err
}

// Act is the transfer that renames (to) or deletes (to "") the item e of folder as the list showed it.
func Act(folder string, e Entry, to string) xfer.Transfer {
	n := func(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
	t := xfer.Transfer{Dir: xfer.Delete, Folder: folder, Name: e.N, NewName: to, Kind: xfer.KindFile, ItemSize: e.S, ItemWritten: n(e.W), ItemID: n(e.I)}
	if to != "" {
		t.Dir = xfer.Rename
	}
	if e.D {
		t.Kind, t.ItemSize, t.ItemWritten = xfer.KindFolder, 0, 0
	}
	return t
}

// Find: the entry of that name, or one that is nowhere.
func Find(es []Entry, name string) Entry {
	for _, e := range es {
		if e.N == name {
			return e
		}
	}
	return Entry{N: name}
}
