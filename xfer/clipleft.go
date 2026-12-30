// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package xfer

import "errors"

// Left: what EraseLeft found of ours in one Windows user's profile.
type Left struct {
	Path string // the pastes' folder, or the level it could not get past
	Was  bool   // something pasted was there
	Why  error  // nil: nothing of ours is there now. ErrLeftBehindLink: it is there, and we do not delete through a link
}

// ErrLeftBehindLink: a link stands in the way to what is left.
var ErrLeftBehindLink = errors.New("behind a link, so it was not deleted")

// EraseLeft is for an UNINSTALL only, and the one place where SYSTEM deletes in a user's folder: the user may be signed out,
// and nothing of ours comes back for them. It takes the folders with our
// 16-hex names out of the profile's AppData\Local\ProxyLink\Clipboard, never deeper than we made them, and then our two
// levels if they are empty. Every level is opened from the handle of the one above it.
//
// Nothing is deleted through a link, wherever it leads. But a person may have moved their AppData that way, so behind one
// we look, and name what is there.
func EraseLeft(fs FS, profile string) Left {
	d, err := fs.OpenDir(profile)
	if errors.Is(err, ErrNotFound) {
		return Left{Path: profile}
	}
	if err != nil {
		return Left{Path: profile, Why: err}
	}
	defer d.Close()
	if d.Remote() {
		return Left{Path: profile, Why: ErrRemote}
	}
	l := &leftWalk{fs: fs}
	was, why := l.in(d, profile, append([]string{"AppData", "Local"}, clipRoot...))
	return Left{Path: l.at, Was: was, Why: why}
}

type leftWalk struct {
	fs   FS
	at   string // how far it came
	link bool   // a link was passed: look only
}

// in: what is below d, which is the folder at, down the levels.
func (l *leftWalk) in(d Dir, at string, levels []string) (was bool, why error) {
	l.at = at
	if len(levels) == 0 {
		return l.sessions(d)
	}
	name := levels[0]
	at = joinFinal(at, name)
	next, info, err := d.OpenChild(name)
	if err == nil && info.Kind == ChildLink {
		l.link = true
		if next, err = l.fs.OpenDir(at); err == nil && next.Remote() {
			next.Close()
			next, err = nil, ErrRemote
		}
	} else if err == nil && info.Kind != ChildFolder {
		return false, nil // a file has the name: nothing of ours
	}
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil || next == nil {
		l.at = at
		return false, err
	}
	was, why = l.in(next, at, levels[1:])
	next.Close()
	if why == nil && !l.link && len(levels) <= len(clipRoot) {
		if err := d.Erase(name); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrNotEmpty) {
			l.at = at
			return was, err
		}
	}
	return was, why
}

func (l *leftWalk) sessions(root Dir) (was bool, why error) {
	for {
		es, more, err := root.List(MaxEntries)
		if err != nil {
			return was, err
		}
		gone := 0
		why = nil
		for _, e := range es {
			if !e.Dir || e.Link || !isSessionName(e.Name) {
				continue // not ours
			}
			was = true
			if l.link {
				return true, ErrLeftBehindLink
			}
			if err := eraseSession(root, e.Name, ""); err != nil {
				why = err
				continue
			}
			gone++
		}
		if more == 0 || gone == 0 {
			return was, why
		}
	}
}
