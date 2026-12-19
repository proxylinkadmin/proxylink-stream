// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"strings"
	"unicode"

	"github.com/proxylinkadmin/proxylink-stream/grant"
)

// NoticeText: what the person at the PC reads ("technician <name>
// connected" and what is allowed). Made
// from the SIGNED grant only: the name passed grant.ValidName, the rights
// are the grant's bits. Greek where the user's Windows speaks Greek.
func NoticeText(name string, r grant.Rights, lang string) string {
	type item struct{ en, el string }
	var items []item
	items = append(items, item{"see this screen", "να βλέπει αυτή την οθόνη"})
	if r.Has(grant.Input) {
		items = append(items, item{"use the mouse and keyboard", "να χειρίζεται το ποντίκι και το πληκτρολόγιο"})
	}
	if r.Has(grant.ClipToPC) {
		items = append(items, item{"put text on this PC's clipboard", "να βάζει κείμενο στο πρόχειρο αυτού του υπολογιστή"})
	}
	if r.Has(grant.ClipFromPC) {
		items = append(items, item{"read text from this PC's clipboard", "να διαβάζει κείμενο από το πρόχειρο αυτού του υπολογιστή"})
	}
	if r.FilesUsable() { // only when files are really usable: the notice names the right at the start, no per-file line
		items = append(items, item{"copy files to and from this PC as the signed-in user", "να αντιγράφει αρχεία προς και από αυτόν τον υπολογιστή ως ο συνδεδεμένος χρήστης"})
	}
	join := func(p []string, and string) string {
		if len(p) == 1 {
			return p[0]
		}
		return strings.Join(p[:len(p)-1], ", ") + " " + and + " " + p[len(p)-1]
	}
	end := func(n string) string { // "Nikos P." takes no second full stop
		if strings.HasSuffix(n, ".") {
			return n
		}
		return n + "."
	}
	var p []string
	if lang == "el" {
		for _, i := range items {
			p = append(p, i.el)
		}
		return "ProxyLink: συνδέθηκε τεχνικός: " + end(name) + " Μπορεί " + join(p, "και") + "."
	}
	for _, i := range items {
		p = append(p, i.en)
	}
	return "ProxyLink: technician " + name + " connected. They can " + join(p, "and") + "."
}

// NoticeMark: what the FOLDED notice says (folded it still says a session
// is open and who): "ProxyLink · " and the technician's initials, from the SIGNED name
// (grant.ValidName: letters, digits, space and . - & ' only). The first
// letter of the first and of the last word; a single word gives its first
// two letters. Upper case in the name's own script.
func NoticeMark(name string) string {
	words := strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '-' })
	var lead []rune
	for _, w := range words {
		for _, r := range w {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				lead = append(lead, r)
				break
			}
		}
	}
	var in []rune
	switch {
	case len(lead) >= 2:
		in = []rune{lead[0], lead[len(lead)-1]}
	case len(lead) == 1:
		for _, r := range words[0] {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				in = append(in, r)
				if len(in) == 2 {
					break
				}
			}
		}
	}
	for i, r := range in {
		in[i] = unicode.ToUpper(r)
	}
	if len(in) == 0 {
		return "ProxyLink"
	}
	return "ProxyLink \u00b7 " + string(in)
}
