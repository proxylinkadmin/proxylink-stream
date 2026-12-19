// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package enchost

import "testing"

// An empty enc_host_token is low-desk (A's token on our private
// desktop; its probe passed with NVIDIA on a test PC),
// with A as its fallback; low, low-deny, low-deny-desk and low-wr are named
// only; nothing names the worker's own token.
func TestTokenLevelDefaultIsLowDesk(t *testing.T) {
	if DefaultTokenLevel != TokenLowDesk {
		t.Fatalf("default %v, want low-desk", DefaultTokenLevel)
	}
	cases := map[string]TokenLevel{"": TokenLowDesk, "low-deny": TokenLowDeny, "low-deny-desk": TokenLowDenyDesk, "low-desk": TokenLowDesk, "low-wr": TokenLowWR, "low": TokenLow}
	for in, want := range cases {
		got, err := ParseTokenLevel(in)
		if err != nil || got != want {
			t.Fatalf("ParseTokenLevel(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"system", "full", "none", "LOW-DENY", " low", "low-deny-desk ", "desk", "low-desk ", "LOW-DESK", "desk-low"} {
		got, err := ParseTokenLevel(in)
		if err == nil {
			t.Fatalf("ParseTokenLevel(%q) accepted", in)
		}
		if got != DefaultTokenLevel {
			t.Fatalf("ParseTokenLevel(%q) refused but gave %v", in, got)
		}
	}
	for l, w := range map[TokenLevel]string{TokenLow: "low", TokenLowDeny: "low-deny", TokenLowWR: "low-wr", TokenLowDenyDesk: "low-deny-desk", TokenLowDesk: "low-desk"} {
		if l.String() != w {
			t.Fatalf("%d.String() = %q", l, l.String())
		}
		back, err := ParseTokenLevel(w)
		if err != nil || back != l {
			t.Fatalf("round trip %q: %v %v", w, back, err)
		}
	}
	if !TokenLowDenyDesk.DenyOnly() || !TokenLowDeny.DenyOnly() || TokenLow.DenyOnly() || TokenLowWR.DenyOnly() || TokenLowDesk.DenyOnly() {
		t.Fatal("DenyOnly wrong")
	}
	if !TokenLowDenyDesk.PrivateDesktop() || !TokenLowDesk.PrivateDesktop() || TokenLowDeny.PrivateDesktop() || TokenLow.PrivateDesktop() || TokenLowWR.PrivateDesktop() {
		t.Fatal("PrivateDesktop wrong")
	}
	if len(AllTokenLevels) != 5 {
		t.Fatal("probe order must hold all five levels")
	}
	seen := map[TokenLevel]bool{}
	for _, l := range AllTokenLevels {
		seen[l] = true
	}
	if len(seen) != 5 || !seen[TokenLowDesk] {
		t.Fatal("AllTokenLevels must name each level once, low-desk included")
	}
}

func TestExitWordsNamesDllInitFailed(t *testing.T) {
	w := ExitWords(0xC0000142)
	for _, s := range []string{"0xc0000142", "STATUS_DLL_INIT_FAILED", "before its own code", "window station"} {
		if !contains(w, s) {
			t.Fatalf("ExitWords(0xC0000142) = %q lacks %q", w, s)
		}
	}
	if !contains(ExitWords(0xC0000005), "0xc0000005") || contains(ExitWords(0xC0000005), "DLL") {
		t.Fatalf("ExitWords(0xC0000005) = %q", ExitWords(0xC0000005))
	}
	if ExitWords(0) != "exit code 0x0" || ExitWords(7) != "exit code 0x7" {
		t.Fatalf("ExitWords(0) = %q", ExitWords(0))
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Only the DEFAULT falls back to A when the private desktop cannot
// be made; a level named in the option never does.
func TestDefaultLaunchFallsBackOnlyWhenNotNamed(t *testing.T) {
	l, err := DefaultLaunch("", false)
	if err != nil || l.Level != TokenLowDesk || !l.FallbackLow || l.Detached || l.HandlesOnly {
		t.Fatalf("default: %+v %v", l, err)
	}
	if l.String() != "low-desk (low if the private desktop cannot be made)" {
		t.Fatalf("default words: %q", l.String())
	}
	for _, w := range []string{"low-desk", "low", "low-deny-desk"} {
		l, err := DefaultLaunch(w, true)
		if err != nil || l.FallbackLow || !l.Detached {
			t.Fatalf("%q: %+v %v", w, l, err)
		}
	}
	if (Launch{Level: TokenLow, FallbackLow: true}).String() != "low" {
		t.Fatal("a fallback word on a level with no private desktop")
	}
	if _, err := DefaultLaunch("system", false); err == nil {
		t.Fatal("system accepted")
	}
}
