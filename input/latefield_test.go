// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package input

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeField: Windows with one Notepad (window 1), as the tests need it.
type fakeField struct {
	focus    uintptr
	away     bool // the input desktop is another one
	readOnly bool
	answers  func(n int) time.Duration // how long the field takes for its n-th answer; negative: it gives none
	put      func(n int) bool          // what the n-th insert says; nil: yes
	asked    int
	puts     int
	within   time.Duration // what the last insert was given
	did      []string
	inStep   bool
}

func (f *fakeField) Step(g func()) { f.inStep = true; g(); f.inStep = false }
func (f *fakeField) step() {
	if !f.inStep {
		panic("not on the injector's thread")
	}
}
func (f *fakeField) Here() bool              { f.step(); return !f.away }
func (f *fakeField) Focus() uintptr          { f.step(); return f.focus }
func (f *fakeField) ReadOnly(h uintptr) bool { f.step(); return f.readOnly }
func (f *fakeField) Answers(h uintptr, within time.Duration) bool {
	f.step()
	f.asked++
	d := time.Duration(0)
	if f.answers != nil {
		d = f.answers(f.asked)
	}
	if d < 0 || d > within {
		time.Sleep(within)
		return false
	}
	time.Sleep(d)
	return true
}
func (f *fakeField) Put(h uintptr, text []uint16, within time.Duration) bool {
	f.step()
	f.puts++
	f.within = within
	f.did = append(f.did, fmt.Sprintf("put %d %q", h, string(utf16.Decode(text))))
	return f.put == nil || f.put(f.puts)
}
func (f *fakeField) Keys(units []uint16) error {
	if f.inStep {
		panic("keys are sent by the injector's own way to its thread")
	}
	f.did = append(f.did, fmt.Sprintf("keys %q", string(utf16.Decode(units))))
	return nil
}

func units(s string) []uint16 { return utf16.Encode([]rune(s)) }

func none(err error) bool {
	var ie *InsertError
	return errors.As(err, &ie) && ie.N == 0 && ie.M == 4 && !ie.Changed
}
func changed(err error) bool {
	var ie *InsertError
	return errors.As(err, &ie) && ie.N == 0 && ie.Changed
}

// What Late decides for one text "ab": how often the field was asked, what was sent, and what it says.
func TestLateDecides(t *testing.T) {
	const never = time.Duration(-1)
	in := func(d ...time.Duration) func(int) time.Duration {
		return func(n int) time.Duration { return d[min(n, len(d))-1] }
	}
	fine := func(err error) bool { return err == nil }
	for name, c := range map[string]struct {
		f      fakeField
		key    bool // a key went out just before
		did    string
		asked  int
		err    func(error) bool
		at, to time.Duration // it took at least, at most
	}{
		"another program":                {fakeField{}, false, `[keys "ab"]`, 0, fine, 0, 2 * time.Second},
		"Notepad":                        {fakeField{focus: 1}, false, `[put 1 "ab"]`, 1, fine, 0, 2 * time.Second},
		"read-only gets keys":            {fakeField{focus: 1, readOnly: true}, false, `[keys "ab"]`, 1, fine, 0, 2 * time.Second},
		"behind a key: quick twice":      {fakeField{focus: 1}, true, `[put 1 "ab"]`, 2, fine, 60 * time.Millisecond, 2 * time.Second},
		"slow between two quick answers": {fakeField{focus: 1, answers: in(0, 60*time.Millisecond, 0, 0)}, true, `[put 1 "ab"]`, 4, fine, 120 * time.Millisecond, 2 * time.Second},
		"it answers after a while":       {fakeField{focus: 1, answers: in(never, never, 0)}, false, `[put 1 "ab"]`, 3, fine, 200 * time.Millisecond, 2 * time.Second},
		"it never answers":               {fakeField{focus: 1, answers: in(never)}, false, `[]`, 0, none, answersMost, answersMost + time.Second},
		"another desktop":                {fakeField{focus: 1, away: true}, false, `[]`, 0, changed, 0, 2 * time.Second},
		"late with the insert: not twice": {fakeField{focus: 1, put: func(int) bool { return false }}, false, `[put 1 "ab"]`, 1,
			func(err error) bool { return errors.Is(err, errLate) }, 0, 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var l Late
			if c.key {
				l.Acts(60 * time.Millisecond)
			}
			began := time.Now()
			err := l.Type(&c.f, units("ab"))
			d := time.Since(began)
			if did := fmt.Sprintf("%v", c.f.did); did != c.did || !c.err(err) || d < c.at || d > c.to {
				t.Errorf("did %s, want %s; error %v; after %v", did, c.did, err, d)
			}
			if c.f.puts > 0 && c.f.within != 500*time.Millisecond { // nothing that lets go is seen meanwhile
				t.Errorf("the insert may take %v", c.f.within)
			}
			if c.f.asked < c.asked {
				t.Errorf("asked %d times, want at least %d", c.f.asked, c.asked)
			}
		})
	}
}

// The desktop changes between the field's answer and the insert.
func TestLateLooksAtTheDesktopOnceMore(t *testing.T) {
	f := &fakeField{focus: 1}
	f.answers = func(int) time.Duration { f.away = true; return 0 }
	var l Late
	if err := l.Type(f, units("ab")); !changed(err) || len(f.did) != 0 {
		t.Errorf("did %v, error %v", f.did, err)
	}
}

// The session's end ends the wait, and nothing is sent.
func TestLateEndsWithTheSession(t *testing.T) {
	f := &fakeField{focus: 1, answers: func(int) time.Duration { return -1 }}
	var l Late
	began := time.Now()
	l.WaitsUntil(func() bool { return time.Since(began) > 200*time.Millisecond }, nil)
	if err := l.Type(f, units("ab")); !errors.Is(err, ErrCut) || len(f.did) != 0 || time.Since(began) > 2*time.Second {
		t.Errorf("did %v, error %v after %v", f.did, err, time.Since(began))
	}
}

// textInj: an injector whose texts fail as the test says.
type textInj struct {
	Injector
	err   error
	texts []string
}

func (f *textInj) Desktop() string              { return "Default" }
func (f *textInj) Approve(string) error         { return nil }
func (f *textInj) Key(uint16, bool, bool) error { return nil }
func (f *textInj) Text(u []uint16) error {
	f.texts = append(f.texts, string(utf16.Decode(u)))
	return f.err
}

// Which texts are refused with the one before them, and which are tried.
func TestTheRestOfAFailedText(t *testing.T) {
	full := strings.Repeat("x", MaxTextUnits)
	for name, c := range map[string]struct {
		first  string
		err    error
		key    bool          // a key comes between the two
		after  time.Duration // the second came so long after the first had failed; negative: before
		tried  bool
		result Result
	}{
		"its next piece":                  {full, &InsertError{M: 512}, false, 100 * time.Millisecond, false, InjectFailed},
		"its next piece, let go":          {full, ErrCut, false, 100 * time.Millisecond, false, Stopped},
		"its next piece, desktop changed": {full, &InsertError{M: 512, Changed: true}, false, 100 * time.Millisecond, false, SecureDesktop},
		"it was in":                       {full, nil, false, 100 * time.Millisecond, true, Applied},
		"a letter that waited behind it":  {"a", errLate, false, -time.Millisecond, false, InjectFailed},
		"a letter that came later":        {"a", errLate, false, time.Millisecond, true, Applied},
		"typed again":                     {full, errLate, false, 2100 * time.Millisecond, true, Applied},
		"behind a key":                    {full, errLate, true, -time.Millisecond, true, Applied},
	} {
		inj := &textInj{err: c.err}
		w := newWorld(t, RightInput)
		w.app.inj = inj
		send := func(e Event, came time.Time) Result {
			_, _, res, _ := w.app.ApplyCame(unlimited(t, w, e), time.Now(), came)
			return res
		}
		began := time.Now()
		if res := send(Event{Kind: KindText, Units: units(c.first)}, began); (res == Applied) != (c.err == nil) {
			t.Fatalf("%s: the first: %v", name, res)
		}
		inj.err = nil
		failed := time.Now()
		if c.key {
			send(key("KeyA", true), failed)
		}
		came := failed.Add(c.after)
		if c.after < 0 {
			came = began // it waited already when the first one failed
		}
		res := send(Event{Kind: KindText, Units: units("b")}, came)
		if tried := len(inj.texts) == 2; tried != c.tried || res != c.result {
			t.Errorf("%s: tried %v, %v", name, tried, res)
		}
	}
}

// The keyboard goes to another window, or a menu opens, while the field is waited for. The text
// goes neither into the old field nor into the new one, and the page is told.
func TestLateLooksAtTheFieldOnceMore(t *testing.T) {
	for name, to := range map[string]uintptr{"another such field": 2, "another program, or a menu": 0} {
		f := &fakeField{focus: 1}
		f.answers = func(n int) time.Duration {
			if n < 3 {
				return -1
			}
			f.focus = to
			return 0
		}
		var l Late
		if err := l.Type(f, units("ab")); !none(err) || len(f.did) != 0 {
			t.Errorf("%s: did %v, error %v", name, f.did, err)
		}
	}
}

// Two messages, cut between CR and LF; and a text that begins with a line end behind a key, or behind a text
// that did not go in, keeps it.
func TestLateKeepsLineEnds(t *testing.T) {
	for name, c := range map[string]struct {
		between func(l *Late, f *fakeField)
		want    string
	}{
		"one text":      {nil, `[put 1 "one\r\n" put 1 "two"]`},
		"a key between": {func(l *Late, _ *fakeField) { l.Acts(0) }, `[put 1 "one\r\n" put 1 "\r\ntwo"]`},
		"a failure in between": {func(l *Late, f *fakeField) {
			f.away = true
			_ = l.Type(f, units("x\r"))
			f.away = false
		}, `[put 1 "one\r\n" put 1 "\r\ntwo"]`},
	} {
		f := &fakeField{focus: 1}
		var l Late
		err1 := l.Type(f, units("one\r"))
		if c.between != nil {
			c.between(&l, f)
		}
		err2 := l.Type(f, units("\ntwo"))
		if did := fmt.Sprintf("%v", f.did); did != c.want || err1 != nil || err2 != nil {
			t.Errorf("%s: %s, want %s (%v, %v)", name, did, c.want, err1, err2)
		}
	}
}

// A key goes out, and the text behind it goes nowhere because the keyboard moved to another such field. That
// key may still wait there: the next text needs two quick answers too.
func TestLateRemembersTheKeyBehindAFailure(t *testing.T) {
	f := &fakeField{focus: 1}
	f.answers = func(int) time.Duration { f.focus = 2; return 0 }
	var l Late
	l.Acts(0)
	if err := l.Type(f, units("ab")); !none(err) {
		t.Fatal(err)
	}
	f.asked = 0
	if err := l.Type(f, units("ab")); err != nil || f.asked < 2 {
		t.Errorf("asked %d times, want 2 at least; %v", f.asked, err)
	}
}

// The page's release stands behind the text. A field that is only slow gets the text, one that stays slow or
// gives no answer does not hold the release back, and the session's end is seen at once in any case.
func TestLateAndTheReleaseBehindTheText(t *testing.T) {
	yes := func() bool { return true }
	slow := func(n int) time.Duration { return 50 * time.Millisecond }
	for name, c := range map[string]struct {
		answers func(int) time.Duration
		over    bool
		in      bool
		most    time.Duration
	}{
		"slow twice": {func(n int) time.Duration { return map[bool]time.Duration{true: 50 * time.Millisecond}[n < 3] }, false, true, 2 * time.Second},
		"slow":       {slow, false, false, 2 * time.Second},
		"dead":       {func(int) time.Duration { return -1 }, false, false, 2 * time.Second},
		"slow, over": {slow, true, false, 450 * time.Millisecond},
	} {
		f := &fakeField{focus: 1, answers: c.answers}
		var l Late
		began := time.Now()
		l.WaitsUntil(func() bool { return c.over && time.Since(began) > 30*time.Millisecond }, yes)
		err := l.Type(f, units("ab"))
		if d := time.Since(began); len(f.did) == 1 != c.in || errors.Is(err, ErrCut) == c.in || d > c.most {
			t.Errorf("%s: did %v, error %v after %v", name, f.did, err, d)
		}
	}
}
