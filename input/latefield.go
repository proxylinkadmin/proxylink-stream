// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"time"
)

// LateField is what Late needs of Windows (package inject): the text field of Windows 11's Notepad, which
// gets a text as ONE message and not as keys. Step runs f on the injector's thread; the others but Keys are
// called inside it only, so nothing of ours comes between a look and what is done after it.
type LateField interface {
	Step(f func())
	Here() bool                                              // the input desktop is still the one the applier approved
	Focus() uintptr                                          // the window that has the keyboard, when it is such a field; else 0
	Answers(h uintptr, within time.Duration) bool            // it answered a question in that time
	ReadOnly(h uintptr) bool                                 // it is one nobody can type into
	Put(h uintptr, text []uint16, within time.Duration) bool // the text where its caret is; false: it did not say in time that it has it
	Keys(units []uint16) error                               // the text as key events, as every other program gets it
}

const (
	answersIn      = 100 * time.Millisecond
	answersQuick   = 30 * time.Millisecond
	answersSoon    = 500 * time.Millisecond
	answersMost    = 3 * time.Second        // so long a field that does not answer is waited for
	insertedWithin = 500 * time.Millisecond // the longest measured for 1,000 units was 160 ms, a message has 256
)

var errLate = errors.New("input: the field did not say in time that it has the text") // it may have it

// Late decides whether, when and how a text goes into such a field.
type Late struct {
	Wait
	settled time.Time // the last key's or button's effect has arrived
	acted   bool      // a key or a button was sent since the last text that went in
	carry   uint16    // what the text before ended with, when the next one may go on with it (FieldText); 0: nothing
}

// Acts: a key or a button goes out now, and its effect has arrived after settle.
func (l *Late) Acts(settle time.Duration) {
	l.acted, l.carry = true, 0 // what comes behind a key does not go on with the text before it
	if t := time.Now().Add(settle); t.After(l.settled) {
		l.settled = t
	}
}

// OtherPerson: the next text is somebody else's: what the one before ended with is not for it.
func (l *Late) OtherPerson() { l.carry = 0 }

// Type: the text into the window that has the keyboard, whatever it is.
func (l *Late) Type(f LateField, units []uint16) error {
	focus := func() (h uintptr) { f.Step(func() { h = f.Focus() }); return h }
	if focus() != 0 {
		// The text goes to the window past the keys: what was pressed just before must have arrived first
		// (an Enter between two texts, the click that chose the place).
		if err := l.Rest(l.settled); err != nil {
			return err
		}
		if h := focus(); h != 0 {
			return l.insert(f, h, units)
		}
	}
	return f.Keys(units)
}

// insert: the text into that one field as ONE step, where its caret is or instead of what is selected. The
// call comes back when the field has it, so the key behind it, a Ctrl+A too, finds all of it. A field that
// does not answer is waited for first, up to answersMost, and then gets nothing. Nothing is sent twice, and
// nothing when the keyboard or the input desktop is elsewhere by now.
func (l *Late) insert(f LateField, h uintptr, units []uint16) (err error) {
	defer func() {
		if err != nil {
			l.carry = 0 // the rest of that text does not come (Applier)
		}
	}()
	var text []uint16
	text, l.carry = FieldText(l.carry, units)
	if len(text) == 0 {
		return nil
	}
	none := &InsertError{N: 0, M: 2 * len(units)} // two events for a character, as the keys count them
	moved, last := false, false
	look := func() (quick bool) {
		f.Step(func() {
			if !f.Here() {
				moved = true
				return
			}
			asked := time.Now()
			last = f.Answers(h, answersIn)
			quick = last && time.Since(asked) <= answersQuick
		})
		return quick
	}
	// The message is handled before any key that still waits there. So behind a key the field has to answer at
	// once, twice, a look apart: a program that is busy with something handles its keys between the two.
	// One that answers, only not at once, is well (it lays out the message before): for a moment it is asked on
	// here, where the page's release behind the text does not end the wait.
	began := time.Now()
	_, err = l.Ready(func() bool {
		for {
			quick := look()
			if quick && l.acted {
				time.Sleep(waitLook)
				quick = look()
			}
			if moved || quick || !last || time.Since(began) > answersSoon || yes(l.over) {
				return moved || quick
			}
			time.Sleep(waitLook)
		}
	}, answersMost)
	switch {
	case err != nil:
		return err
	case !moved && !last:
		return none
	}
	plain := false
	err = none
	f.Step(func() {
		switch {
		case moved || !f.Here():
			none.Changed = true
		case f.Focus() != h: // the keyboard went elsewhere during the wait: neither here nor there
		case f.ReadOnly(h):
			plain = true // this message would write into it all the same
		case !f.Put(h, text, insertedWithin):
			err = errLate // never again
		default:
			err, l.acted = nil, false
		}
	})
	if plain {
		return f.Keys(units)
	}
	return err
}
