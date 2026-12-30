// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// The key log: one JSON line per message on
// 'i' that ingest FORWARDED, written when the PC's answer for it arrives, and
// saying what the PC did. It holds the scan code the PC received, the
// modifiers held on the PC at that moment (from the keys the PC APPLIED), and
// the PC's keyboard layout when it applied the key. It never holds the
// browser's KeyboardEvent.key: that describes the technician's layout, not
// what the PC typed, and the page could put anything in it.
//
// Typed text ('t') is logged as typed (parity with a recorded key). Clipboard
// messages are logged by direction and length only, never their text.
// Mouse moves are not logged.
//
// A forwarded message the PC never answered (the session ended first) is
// written at Close with result "no_answer": a key that was sent and not
// confirmed must not read as one that was never sent (Rule 2).
type Line struct {
	TMs    int64    `json:"t_ms"`    // when the PC's answer arrived, since the session began
	SentMs int64    `json:"sent_ms"` // when ingest forwarded it
	Seq    uint64   `json:"seq"`
	Kind   string   `json:"kind"`
	Code   string   `json:"code,omitempty"` // the physical key, by OUR list's name for the scan code
	Scan   string   `json:"scan,omitempty"`
	Mods   []string `json:"mods,omitempty"`   // held on the PC when this key was applied
	Layout string   `json:"layout,omitempty"` // the PC's layout then, e.g. "EL 0408"
	Text   string   `json:"text,omitempty"`
	Button string   `json:"button,omitempty"`
	X      *uint16  `json:"x,omitempty"`
	Y      *uint16  `json:"y,omitempty"`
	Steps  []int16  `json:"steps,omitempty"` // wheel: vertical, horizontal (1/120 notch)
	Dir    string   `json:"dir,omitempty"`   // clipboard: to_pc | from_pc
	Length int      `json:"length,omitempty"`
	// clipboard, to_pc: files | picture | text, and how many. Never a name, a size or what is in it.
	What  string `json:"what,omitempty"`
	Count uint32 `json:"count,omitempty"`
	// A short insert: Windows inserted Inserted of Of events of this
	// message (two per typed character), and nothing was sent twice.
	Inserted *int   `json:"inserted,omitempty"`
	Of       int    `json:"of,omitempty"`
	By       string `json:"by,omitempty"`     // "pc": a release the PC made by itself
	Reason   string `json:"reason,omitempty"` // why it did
	Result   string `json:"result"`
}

// LayoutWord: a LANGID as a short word ("EL 0408").
func LayoutWord(lang uint16) string {
	if lang == 0 {
		return ""
	}
	names := map[uint16]string{0x08: "EL", 0x09: "EN", 0x07: "DE", 0x0C: "FR", 0x10: "IT", 0x0A: "ES", 0x13: "NL",
		0x16: "PT", 0x19: "RU", 0x1F: "TR", 0x02: "BG", 0x18: "RO"}
	if n, ok := names[lang&0x3FF]; ok {
		return fmt.Sprintf("%s %04X", n, lang)
	}
	return fmt.Sprintf("%04X", lang)
}

// PasteWord: what a KindClipFiles is of, for a log line.
func PasteWord(what byte) string {
	switch what {
	case PasteFiles:
		return "files"
	case PastePicture:
		return "picture"
	case PasteText:
		return "text"
	}
	return ""
}

type pend struct {
	at time.Time
	ev Event
}

// KeyLog collects forwarded messages and writes a line per PC answer.
type KeyLog struct {
	mu    sync.Mutex
	w     io.Writer // nil: lines are kept in memory only (tests)
	t0    time.Time
	pend  map[uint64]pend
	mods  int
	lines []Line
	keep  bool
}

// NewKeyLog: w may be nil; keep=true keeps every line in memory too.
func NewKeyLog(w io.Writer, t0 time.Time, keep bool) *KeyLog {
	return &KeyLog{w: w, t0: t0, pend: map[uint64]pend{}, keep: keep}
}

// Forwarded: ingest sent this message (seq on 'i') to the PC.
func (k *KeyLog) Forwarded(seq uint64, ev Event, now time.Time) {
	if ev.Kind == KindMove {
		return
	}
	k.mu.Lock()
	k.pend[seq] = pend{at: now, ev: ev}
	k.mu.Unlock()
}

// Answered: the PC's answer for seq. n: units of clipboard text it returned.
func (k *KeyLog) Answered(seq uint64, res Result, lang uint16, n int, now time.Time) {
	k.Ack(Ack{Ch: ChanIn, Seq: seq, Result: res, Lang: lang, N: uint16(n)}, now)
}

// Ack: one acknowledgement from the PC, as it arrived: an answer for a
// forwarded message, or a release the PC made by itself (AckPCRelease).
func (k *KeyLog) Ack(a Ack, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if a.Ch == AckPCRelease {
		k.pcRelease(a, now)
		return
	}
	p, ok := k.pend[a.Seq]
	if !ok {
		return // not one we forwarded: the PC's word about nothing is not logged
	}
	delete(k.pend, a.Seq)
	l, ok := k.line(a.Seq, p, a.Result.String(), a.Lang, int(a.N), now)
	if !ok {
		return
	}
	if a.Result == InjectFailed && a.Of > 0 {
		n := int(a.N)
		l.Inserted, l.Of = &n, int(a.Of)
	}
	k.emit(l)
}

// pcRelease: the PC let go by itself and said so. The line is written in the
// order the PC sent it, and the modifiers follow what it released.
func (k *KeyLog) pcRelease(a Ack, now time.Time) {
	reason := byte(a.Result)
	l := Line{TMs: now.Sub(k.t0).Milliseconds(), SentMs: now.Sub(k.t0).Milliseconds(), Kind: "release_all",
		By: "pc", Reason: ReasonWord(reason), Result: Applied.String()}
	if reason == ReasonHeld30s {
		key := Key{Scan: a.N, Ext: a.Lang == 1}
		l.Kind = "release"
		l.Code = CodeName(key.Scan, key.Ext)
		l.Scan = fmt.Sprintf("0x%02x", key.Scan)
		if key.Ext {
			l.Scan = "e0 " + l.Scan
		}
		k.mods &^= ModOf(key)
		l.Mods = ModWords(k.mods)
	} else {
		k.mods = 0
	}
	k.emit(l)
}

// Close: everything still waiting is written as "no_answer", in sequence
// order.
func (k *KeyLog) Close(now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	seqs := make([]uint64, 0, len(k.pend))
	for seq := range k.pend {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for _, seq := range seqs {
		if l, ok := k.line(seq, k.pend[seq], "no_answer", 0, 0, now); ok {
			k.emit(l)
		}
		delete(k.pend, seq)
	}
}

func (k *KeyLog) line(seq uint64, p pend, res string, lang uint16, n int, now time.Time) (Line, bool) {
	ev := p.ev
	l := Line{TMs: now.Sub(k.t0).Milliseconds(), SentMs: p.at.Sub(k.t0).Milliseconds(), Seq: seq, Result: res}
	switch ev.Kind {
	case KindKey:
		l.Kind = "up"
		if ev.Down {
			l.Kind = "down"
			if ev.Flags&FlagRepeat != 0 {
				l.Kind = "repeat"
			}
		}
		l.Code = CodeName(ev.Scan, ev.Extended())
		l.Scan = fmt.Sprintf("0x%02x", ev.Scan)
		if ev.Extended() {
			l.Scan = "e0 " + l.Scan
		}
		l.Layout = LayoutWord(lang)
		l.Mods = ModWords(k.mods)
		if res == Applied.String() {
			if m := ModOf(Key{ev.Scan, ev.Extended()}); m != 0 {
				if ev.Down {
					k.mods |= m
				} else {
					k.mods &^= m
				}
			}
		}
	case KindText:
		l.Kind, l.Text, l.Layout = "text", ev.Text(), LayoutWord(lang)
	case KindButton:
		l.Kind = "button_up"
		if ev.Down {
			l.Kind = "button_down"
		}
		l.Button = []string{"", "left", "right", "middle", "x1", "x2"}[ev.Button]
		x, y := ev.X, ev.Y
		l.X, l.Y = &x, &y
	case KindWheel:
		l.Kind, l.Steps = "wheel", []int16{ev.DY, ev.DX}
	case KindRelease:
		l.Kind = "release_all"
		if res == Applied.String() {
			k.mods = 0
		}
	case KindSAS:
		l.Kind = "ctrl_alt_del"
	case KindLock:
		l.Kind = "lock"
	case KindClipPut:
		l.Kind, l.Dir, l.Length = "clipboard", "to_pc", len(ev.Units)
	case KindClipFiles:
		l.Kind, l.Dir, l.What, l.Count = "clipboard", "to_pc", PasteWord(ev.What), ev.Count
	case KindClipGet:
		l.Kind, l.Dir, l.Length = "clipboard", "from_pc", n
	default:
		return l, false
	}
	return l, true
}

func (k *KeyLog) emit(l Line) {
	if k.keep {
		k.lines = append(k.lines, l)
	}
	if k.w != nil {
		b, _ := json.Marshal(l)
		_, _ = k.w.Write(append(b, '\n'))
	}
}

// Lines: what was written (keep=true).
func (k *KeyLog) Lines() []Line {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Line(nil), k.lines...)
}
