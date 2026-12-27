// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package screens

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func two() List {
	return List{Shown: 1, Why: WhyStart, FirstTS: 90000, Outputs: []Output{
		{ID: 1, Main: true, X: 0, Y: 0, W: 1920, H: 1080},
		{ID: 2, X: 1920, Y: 0, W: 1920, H: 1080},
	}}
}

func TestAListGoesThereAndBack(t *testing.T) {
	l := two()
	l.Outputs = append(l.Outputs, Output{ID: 7, Cannot: true, X: -1080, Y: -300, W: 1080, H: 1920})
	b := Marshal(l)
	if len(b) != headLen+3*outLen {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := Parse(b)
	if err != nil || !reflect.DeepEqual(got, l) {
		t.Fatalf("%+v %v", got, err)
	}
	s := Text(l)
	if got, err = ParseText(s); err != nil || !reflect.DeepEqual(got, l) {
		t.Fatalf("text %q: %+v %v", s, got, err)
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			t.Fatalf("the word holds %q", c)
		}
	}
}

func full() List {
	l := List{Shown: 16, Why: WhyChanged, FirstTS: 0xffffffff}
	for i := 0; i < MaxOutputs; i++ {
		l.Outputs = append(l.Outputs, Output{ID: uint8(i + 1), Main: i == 0, X: int32(i%4) * 4000, Y: int32(i/4) * 4000, W: 3840, H: 2160})
	}
	return l
}

func TestTheLongestListIsBounded(t *testing.T) {
	l := full()
	if b := Marshal(l); len(b) != MaxWire {
		t.Fatalf("%d bytes, MaxWire %d", len(b), MaxWire)
	}
	if s := Text(l); len(s) != MaxText || len(s) > 224 {
		t.Fatalf("%d characters, MaxText %d", len(s), MaxText)
	}
}

// What no side believes. Each of these is refused by Check, so it is never made into bytes, and
// its bytes (made by hand) are never read.
func TestCheckRefuses(t *testing.T) {
	bad := map[string]func(*List){
		"no screens":            func(l *List) { l.Outputs = nil },
		"seventeen":             func(l *List) { *l = full(); l.Outputs = append(l.Outputs, Output{ID: 1, X: 30000, W: 100, H: 100}) },
		"two main screens":      func(l *List) { l.Outputs[1].Main = true },
		"no main screen":        func(l *List) { l.Outputs[0].Main = false },
		"an id twice":           func(l *List) { l.Outputs[1].ID = 1 },
		"id 0":                  func(l *List) { l.Outputs[1].ID = 0 },
		"id 17":                 func(l *List) { l.Outputs[1].ID = 17 },
		"shown is not listed":   func(l *List) { l.Shown = 3 },
		"shown cannot be shown": func(l *List) { l.Outputs[0].Cannot = true },
		"overlap":               func(l *List) { l.Outputs[1].X = 1000 },
		"the same rectangle":    func(l *List) { l.Outputs[1].X = 0 },
		"too wide":              func(l *List) { l.Outputs[1].W = MaxSide + 1 },
		"no height":             func(l *List) { l.Outputs[1].H = 1 },
		"too far left":          func(l *List) { l.Outputs[1].X = -40000 },
		"too far down":          func(l *List) { l.Outputs[1].Y = 40000 },
		"an unknown reason":     func(l *List) { l.Why = 4 },
	}
	for name, f := range bad {
		l := two()
		f(&l)
		if Check(l) == nil {
			t.Errorf("%s: taken", name)
		}
		if Marshal(l) != nil || Text(l) != "" {
			t.Errorf("%s: made into bytes", name)
		}
	}
	good := Marshal(two())
	for name, f := range map[string]func([]byte) []byte{
		"another version":  func(b []byte) []byte { b[0] = 2; return b },
		"an unknown flag":  func(b []byte) []byte { b[headLen+1] |= 4; return b },
		"a byte too many":  func(b []byte) []byte { return append(b, 0) },
		"a byte too few":   func(b []byte) []byte { return b[:len(b)-1] },
		"the head alone":   func(b []byte) []byte { return b[:headLen] },
		"nothing":          func(b []byte) []byte { return nil },
		"two mains (flag)": func(b []byte) []byte { b[headLen+outLen+1] |= flagMain; return b },
	} {
		if _, err := Parse(f(append([]byte(nil), good...))); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	for _, s := range []string{"", "=", "AQ", "not base64 !", string(bytes.Repeat([]byte{'A'}, MaxText+1)), Text(two()) + "="} {
		if _, err := ParseText(s); err == nil {
			t.Errorf("text %q: parsed", s)
		}
	}
}

func TestFitsThePicture(t *testing.T) {
	l := two()
	if !l.Fits(1920, 1080) || !l.Fits(1918, 1080) || l.Fits(1922, 1080) || l.Fits(1920, 1082) || l.Fits(0, 0) {
		t.Fatal("Fits")
	}
	l.Shown = 9
	if l.Fits(10, 10) {
		t.Fatal("a shown screen that is not listed fits nothing")
	}
}

// The main screen is 1 wherever it stands; the others from left to right, then top to bottom.
func TestNumbers(t *testing.T) {
	outs := []Output{
		{ID: 5, X: 1920, Y: 0, W: 1920, H: 1080},
		{ID: 2, Main: true, X: 0, Y: 0, W: 1920, H: 1080},
		{ID: 9, X: -1920, Y: 0, W: 1920, H: 1080},
		{ID: 3, X: -1920, Y: 1080, W: 1920, H: 1080},
	}
	want := map[uint8]int{2: 1, 9: 2, 3: 3, 5: 4}
	if got := Numbers(outs); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestAtOrAfterWraps(t *testing.T) {
	for _, c := range []struct {
		ts, first uint32
		want      bool
	}{{100, 100, true}, {101, 100, true}, {99, 100, false}, {5, 0xfffffff0, true}, {0xfffffff0, 5, false}, {0x80000000, 0, false}, {0x7fffffff, 0, true}} {
		if AtOrAfter(c.ts, c.first) != c.want {
			t.Errorf("%d at or after %d: want %v", c.ts, c.first, c.want)
		}
	}
}

// ---- the fixture the other sides read ---------------------------------------------------------

type fixture struct {
	Note    string       `json:"note"`
	Good    []fixtureRow `json:"good"`
	Refused []fixtureBad `json:"refused"`
}
type fixtureRow struct {
	Name    string      `json:"name"`
	Text    string      `json:"text"`
	Shown   uint8       `json:"shown"`
	Why     uint8       `json:"why"`
	FirstTS uint32      `json:"first_ts"`
	Outputs []fixtureOn `json:"outputs"`
}
type fixtureOn struct {
	ID     uint8 `json:"id"`
	Number int   `json:"number"`
	Main   bool  `json:"main"`
	Cannot bool  `json:"cannot"`
	X      int32 `json:"x"`
	Y      int32 `json:"y"`
	W      int32 `json:"w"`
	H      int32 `json:"h"`
}
type fixtureBad struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

func buildFixture() fixture {
	fx := fixture{Note: "Written by the screens package (go test ./screens with SCREENS_WRITE_FIXTURE=1). Every reader must parse each good row to exactly these numbers and refuse each refused row."}
	row := func(name string, l List) {
		r := fixtureRow{Name: name, Text: Text(l), Shown: l.Shown, Why: l.Why, FirstTS: l.FirstTS}
		nums := Numbers(l.Outputs)
		for _, o := range l.Outputs {
			r.Outputs = append(r.Outputs, fixtureOn{o.ID, nums[o.ID], o.Main, o.Cannot, o.X, o.Y, o.W, o.H})
		}
		fx.Good = append(fx.Good, r)
	}
	row("two screens, the main one shown", two())
	l := two()
	l.Shown, l.Why, l.FirstTS = 2, WhyAsked, 4000000000
	row("two screens of one size, the second shown, a timestamp past 2^31", l)
	row("one screen", List{Shown: 4, Why: WhyLost, FirstTS: 1, Outputs: []Output{{ID: 4, Main: true, W: 1366, H: 768}}})
	row("a screen left of the main one and a turned one", List{Shown: 1, Why: WhyChanged, FirstTS: 7, Outputs: []Output{
		{ID: 3, X: -2560, Y: -200, W: 2560, H: 1440}, {ID: 1, Main: true, W: 1920, H: 1080}, {ID: 2, Cannot: true, X: 1920, W: 1080, H: 1920}}})
	row("sixteen screens", full())
	raw := func(name string, b []byte) {
		fx.Refused = append(fx.Refused, fixtureBad{name, enc.EncodeToString(b)})
	}
	hand := func(l List) []byte { // the bytes of a list Check refuses
		b := []byte{version, l.Shown, l.Why, 0, 0, 0, 1}
		for _, o := range l.Outputs {
			fl := byte(0)
			if o.Main {
				fl |= flagMain
			}
			if o.Cannot {
				fl |= flagCannot
			}
			b = append(b, o.ID, fl, byte(uint16(o.X)>>8), byte(o.X), byte(uint16(o.Y)>>8), byte(o.Y), byte(o.W>>8), byte(o.W), byte(o.H>>8), byte(o.H))
		}
		return b
	}
	good := Marshal(two())
	mut := func(f func(*List)) []byte { l := two(); f(&l); return hand(l) }
	raw("another version", append([]byte{2}, good[1:]...))
	raw("an unknown flag bit", func() []byte { b := append([]byte(nil), good...); b[headLen+1] |= 0x80; return b }())
	raw("one byte too many", append(append([]byte(nil), good...), 0))
	raw("no screens", good[:headLen])
	raw("seventeen screens", func() []byte {
		l := full()
		l.Outputs = append(l.Outputs, Output{ID: 1, X: 30000, W: 100, H: 100})
		return hand(l)
	}())
	raw("two main screens", mut(func(l *List) { l.Outputs[1].Main = true }))
	raw("no main screen", mut(func(l *List) { l.Outputs[0].Main = false }))
	raw("an id twice", mut(func(l *List) { l.Outputs[1].ID = 1 }))
	raw("id 17", mut(func(l *List) { l.Outputs[1].ID = 17 }))
	raw("the shown screen is not listed", mut(func(l *List) { l.Shown = 5 }))
	raw("the shown screen cannot be shown", mut(func(l *List) { l.Outputs[0].Cannot = true }))
	raw("two screens overlap", mut(func(l *List) { l.Outputs[1].X = 1000 }))
	raw("a screen 1 pixel high", mut(func(l *List) { l.Outputs[1].H = 1 }))
	raw("a screen wider than 16384", mut(func(l *List) { l.Outputs[1].W = 20000 }))
	raw("an unknown reason", mut(func(l *List) { l.Why = 9 }))
	word := Text(two())
	fx.Refused = append(fx.Refused, fixtureBad{"not this alphabet", "AQEB+/8="}, fixtureBad{"padding", word + "="}, fixtureBad{"empty", ""},
		fixtureBad{"a carriage return inside the word", word[:8] + "\r" + word[8:]},
		fixtureBad{"a line feed inside the word", word[:8] + "\n" + word[8:]},
		fixtureBad{"a line feed after the word", word + "\n"},
		fixtureBad{"a space before the word", " " + word},
		fixtureBad{"the other base64 alphabet", "AQEAAAFfkAEBAAAAAAeABDgCAAeAAAAHgAQ4+/8"})
	return fx
}

func TestTheFixtureIsThisCodes(t *testing.T) {
	fx := buildFixture()
	for _, r := range fx.Good {
		if _, err := ParseText(r.Text); err != nil {
			t.Fatalf("good row %q: %v", r.Name, err)
		}
	}
	for _, r := range fx.Refused {
		if _, err := ParseText(r.Text); err == nil {
			t.Fatalf("refused row %q parses", r.Name)
		}
	}
	want, _ := json.MarshalIndent(fx, "", "  ")
	want = append(want, '\n')
	if os.Getenv("SCREENS_WRITE_FIXTURE") == "1" {
		if err := os.WriteFile("testdata/outputs.json", want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile("testdata/outputs.json")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("testdata/outputs.json is not what this code makes (%v): run with SCREENS_WRITE_FIXTURE=1 and read the difference", err)
	}
}

// The word is one word: a reader in another language decodes it with a decoder that skips
// nothing, so this one must not skip anything either. What parses is exactly what Text writes.
func TestParseTextTakesOnlyWhatTextWrites(t *testing.T) {
	w := Text(two())
	for _, bad := range []string{w[:5] + "\r" + w[5:], w[:5] + "\n" + w[5:], w + "\n", "\n" + w, w + " ", w[:5] + "\r\n" + w[5:], w + "\x00"} {
		if _, err := ParseText(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	// the last character's unused bits must be zero: another spelling of the same bytes is refused
	b := []byte(w)
	for c := byte('A'); c <= 'z'; c++ {
		b[len(b)-1] = c
		if l, err := ParseText(string(b)); err == nil && Text(l) != string(b) {
			t.Fatalf("%q parsed and is not what Text writes", b)
		}
	}
}

// FuzzParseText: whatever parses is a list that passes Check and is written back as the same
// word; nothing panics. Run it for a while after any change here:
//
//	go test ./screens -run XXX -fuzz FuzzParseText -fuzztime 60s
func FuzzParseText(f *testing.F) {
	f.Add(Text(two()))
	f.Add(Text(full()))
	f.Add("")
	f.Add("AQEB")
	f.Add(Text(two())[:9] + "\r" + Text(two())[9:])
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParseText(s)
		if err != nil {
			return
		}
		if Check(l) != nil {
			t.Fatalf("%q parsed into a list its own check refuses", s)
		}
		if Text(l) != s {
			t.Fatalf("%q parsed and is written back as %q", s, Text(l))
		}
	})
}

// FuzzParse: the bytes' side of the same promise.
func FuzzParse(f *testing.F) {
	f.Add(Marshal(two()))
	f.Add(Marshal(full()))
	f.Add([]byte{1, 1, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Parse(b)
		if err != nil {
			return
		}
		if !bytes.Equal(Marshal(l), b) {
			t.Fatalf("% x parsed and is written back as % x", b, Marshal(l))
		}
	})
}
