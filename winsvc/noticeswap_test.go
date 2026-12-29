// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The new notice stands before the old one goes; when it does not start or does not stay, the old one stands.
func TestANewNoticeStandsBeforeTheOldOneGoes(t *testing.T) {
	no := errors.New("no")
	for _, c := range []struct {
		name        string
		start, stay error
		want        string
	}{
		{"all is well", nil, nil, "start stays stand end"},
		{"it does not start", no, nil, "start"},
		{"it ends at once", nil, no, "start stays drop"},
	} {
		var did []string
		do := func(s string) { did = append(did, s) }
		err := swapNotice(func() (func() error, func(), func(), error) {
			do("start")
			return func() error { do("stays"); return c.stay }, func() { do("drop") }, func() { do("stand") }, c.start
		}, func() { do("end") })
		if got := strings.Join(did, " "); got != c.want || (err != nil) != (c.start != nil || c.stay != nil) {
			t.Errorf("%s: %s (%v), want %s", c.name, got, err, c.want)
		}
	}
}

// Both ways a notice for several people is replaced go through it, the nudge of a clipboard request too. The
// code is Windows', so its text is read here.
func TestSeveralPeoplesNoticeIsAlwaysSwapped(t *testing.T) {
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := func(name string) string {
		m := regexp.MustCompile(`(?ms)^func \(p \*platform\) ` + name + `\(.*?^}`).FindString(string(b))
		if m == "" {
			t.Fatalf("no %s", name)
		}
		return m
	}
	if !strings.Contains(body("ChangeNotice"), "return p.changeNotice(") || !strings.Contains(body("changeNotice"), "swapNotice(") {
		t.Error("ChangeNotice does not swap")
	}
	if !regexp.MustCompile(`(?s)len\(a\) == 6 \{.*?show = p\.changeNotice\n\t}.*show\(a\)`).MatchString(body("NudgeNotice")) {
		t.Error("NudgeNotice for several people does not swap")
	}
}

// A notice that has no room for its names needed up to 0.8 s to end, and it was taken for
// one that stands after 0.3 s. Now only its own event counts, which it sets once its window stands.
func TestANoticeCountsOnlyOnceItsWindowStands(t *testing.T) {
	if err := stood(0); err != nil {
		t.Error(err)
	}
	for _, first := range []uint32{1, 0x102, 0xFFFFFFFF} { // its process ended; time is over; the wait failed
		if stood(first) == nil {
			t.Errorf("%#x counts as shown", first)
		}
	}
	for file, want := range map[string]string{
		"platform_windows.go":         `WaitForMultipleObjects\(\[\]windows\.Handle\{shown, proc\}, false, noticeShown\)\n\t+return stood\(first\)`,
		"../notice/notice_windows.go": `(?s)s\.shape\.Refused\(\).*procShowWindow\.Call\(hw, swShowNA\)\n\tif shown != 0 \{\n\t\t_ = windows\.SetEvent`,
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(want).Match(b) {
			t.Errorf("%s does not hold %s", file, want)
		}
	}
}
