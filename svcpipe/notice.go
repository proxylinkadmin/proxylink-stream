// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package svcpipe

import (
	"fmt"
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
		what := item{"text", "κείμενο"}
		if mayPaste(r) {
			what = item{"text, pictures and files", "κείμενο, εικόνες και αρχεία"}
		}
		items = append(items, item{"put " + what.en + " on this PC's clipboard", "να βάζει " + what.el + " στο πρόχειρο αυτού του υπολογιστή"})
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

// ---- several people, and guests ----
//
// The words of the notice stand only here.

// Person: one of those a notice names, as their signed grant says.
type Person struct {
	Who, Team string
	Rights    grant.Rights
}

func (p Person) guest() bool { return p.Rights.Has(grant.Guest) }

// UnnamedGuest: the server's word for a share link without a name.
const UnnamedGuest = "A guest"

// NoticeOf: the notice for these people, members and guests, in the order they
// came. One member alone gets today's text, letter for letter.
func NoticeOf(all []Person) Notice {
	if len(all) == 1 && !all[0].guest() {
		p := all[0]
		name := p.Who
		if p.Team != "" {
			name += " (" + p.Team + ")"
		}
		mark := NoticeMark(p.Who)
		return Notice{EN: NoticeText(name, p.Rights, "en"), EL: NoticeText(name, p.Rights, "el"), MarkEN: mark, MarkEL: mark}
	}
	n := Notice{EN: peopleEN(all), EL: peopleEL(all)}
	if len(all) == 1 {
		n.MarkEN, n.MarkEL = "ProxyLink \u00b7 Guest", "ProxyLink \u00b7 Επισκέπτης"
	} else {
		n.MarkEN, n.MarkEL = fmt.Sprintf("ProxyLink \u00b7 %d people", len(all)), fmt.Sprintf("ProxyLink \u00b7 %d άτομα", len(all))
	}
	return n
}

// team: the company once behind the number when it is everybody's; else it
// stands behind each name.
func team(all []Person) (once string, each bool) {
	for _, p := range all {
		if p.Team != all[0].Team {
			return "", true
		}
	}
	if all[0].Team == "" {
		return "", false
	}
	return " (" + all[0].Team + ")", false
}

func named(p Person, each bool) string {
	if each && p.Team != "" {
		return p.Who + " (" + p.Team + ")"
	}
	return p.Who
}

// groups: the members with the same rights share a sentence; a guest has one of
// their own, always, and the guests come last.
func groups(all []Person) (gs [][]Person) {
	at := map[grant.Rights]int{}
	for _, p := range all {
		if p.guest() {
			continue
		}
		if i, ok := at[p.Rights]; ok {
			gs[i] = append(gs[i], p)
			continue
		}
		at[p.Rights] = len(gs)
		gs = append(gs, []Person{p})
	}
	for _, p := range all {
		if p.guest() {
			gs = append(gs, []Person{p})
		}
	}
	return gs
}

func list(p []string, and string) string {
	if len(p) == 1 {
		return p[0]
	}
	return strings.Join(p[:len(p)-1], ", ") + and + p[len(p)-1]
}

func peopleEN(all []Person) string {
	once, each := team(all)
	head := fmt.Sprintf("ProxyLink: %d people are connected%s.", len(all), once)
	if len(all) == 1 {
		head = fmt.Sprintf("ProxyLink: 1 person is connected%s.", once)
	}
	for _, g := range groups(all) {
		var names []string
		for _, p := range g {
			names = append(names, named(p, each))
		}
		who := list(names, " and ")
		if g[0].guest() && g[0].Who != UnnamedGuest {
			who = "Guest: " + who
		}
		head += " " + who + " can " + canEN(g[0].Rights) + "."
	}
	return head
}

func canEN(r grant.Rights) string {
	can := []string{"see this screen"}
	if r.Has(grant.Input) {
		can = append(can, "use the mouse and keyboard")
	}
	if what := copies(r, "text", "files", " and "); what != "" {
		can = append(can, "copy "+what+" to and from this PC")
	}
	if mayPaste(r) { // only to the PC
		can = append(can, "put pictures on its clipboard")
	}
	if len(can) > 2 {
		return list(can, ", and ")
	}
	return list(can, " and ")
}

// copies: text, files or both.
func copies(r grant.Rights, text, files, and string) string {
	var w []string
	if r&(grant.ClipToPC|grant.ClipFromPC) != 0 {
		w = append(w, text)
	}
	if r.FilesUsable() {
		w = append(w, files)
	}
	if len(w) == 0 {
		return ""
	}
	return list(w, and)
}

func peopleEL(all []Person) string {
	once, each := team(all)
	head := fmt.Sprintf("ProxyLink: είναι συνδεδεμένα %d άτομα%s.", len(all), once)
	if len(all) == 1 {
		head = fmt.Sprintf("ProxyLink: είναι συνδεδεμένο 1 άτομο%s.", once)
	}
	for _, g := range groups(all) {
		var names []string
		for _, p := range g {
			names = append(names, named(p, each))
		}
		who, can := list(names, " και "), "μπορεί "+canEL(g[0].Rights, false)
		if len(g) > 1 {
			can = "μπορούν " + canEL(g[0].Rights, true)
		}
		switch {
		case g[0].guest() && g[0].Who == UnnamedGuest:
			who = "Ένας επισκέπτης"
			if each && g[0].Team != "" {
				who += " (" + g[0].Team + ")"
			}
			who += " " + can
		case g[0].guest() && len(all) == 1: // two sentences: there is nobody else to tell them from
			who = "Επισκέπτης: " + strings.TrimSuffix(who, ".") + ". " + strings.Replace(can, "μπορεί", "Μπορεί", 1)
		case g[0].guest():
			who = "Επισκέπτης: " + who + ": " + can
		default:
			who += ": " + can
		}
		head += " " + who + "."
	}
	return head
}

func canEL(r grant.Rights, many bool) string {
	see, use, copy, put := "να βλέπει", "να χειρίζεται", "να αντιγράφει", "να βάζει"
	if many {
		see, use, copy, put = "να βλέπουν", "να χειρίζονται", "να αντιγράφουν", "να βάζουν"
	}
	can := []string{see + " αυτή την οθόνη"}
	if r.Has(grant.Input) {
		can = append(can, use+" το ποντίκι και το πληκτρολόγιο")
	}
	if what := copies(r, "κείμενο", "αρχεία", " και "); what != "" {
		can = append(can, copy+" "+what+" προς και από αυτόν τον υπολογιστή")
	}
	if mayPaste(r) {
		can = append(can, put+" εικόνες στο πρόχειρό του")
	}
	return list(can, " και ")
}
