// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winsvc

import (
	"sync"

	"github.com/proxylinkadmin/proxylink-stream/notice"
)

// noticeAgain: how often one technician's window shows a notice again that somebody closed.
const noticeAgain = 3

// noticeProc is one notice on the screen. wait returns its exit code when it is gone and is called once;
// end ends it and is called once.
type noticeProc interface {
	wait() uint32
	end()
}

// noticeKeeper keeps the notice of a support session on the screen. It is the only thing there that says
// somebody is watching, and it carries End session, so the person must not lose it while a technician
// goes on: ended in any other way (Task Manager, a fault) it is shown again, noticeAgain times, and after
// that, or when it cannot be shown, lost is called, which ends the technician's window. On a managed PC
// it is only written down (platform.ShowNotice): that PC has an owner who agreed to it.
type noticeKeeper struct {
	personEnd func() // End session was pressed
	lost      func()
	logf      func(string, ...any)

	mu  sync.Mutex
	cur noticeProc
	gen int // which show is the current one
}

// show: a new window of a technician. start is kept for showing the same notice again.
func (k *noticeKeeper) show(start func() (noticeProc, error)) error {
	k.end()
	k.mu.Lock()
	defer k.mu.Unlock()
	p, err := start()
	if err != nil {
		return err
	}
	k.cur = p
	k.gen++
	go k.watch(p, k.gen, start)
	return nil
}

// end: the technician's window ended.
func (k *noticeKeeper) end() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gen++
	if k.cur != nil {
		k.cur.end()
		k.cur = nil
	}
}

func (k *noticeKeeper) watch(p noticeProc, gen int, start func() (noticeProc, error)) {
	for again := 0; p != nil; again++ {
		code := p.wait()
		if code == notice.ExitEnd {
			k.personEnd() // also when the notice was just being replaced: the person did press it
			return
		}
		p = k.again(gen, again, code, start)
	}
}

// again: the notice ended with this code and nobody pressed End session. nil: no other one is shown.
func (k *noticeKeeper) again(gen, again int, code uint32, start func() (noticeProc, error)) noticeProc {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gen != gen {
		return nil // the service ended it
	}
	k.cur.end()
	k.cur = nil
	if again >= noticeAgain {
		k.logf("support: the notice was closed on the PC once more (exit code %d): it is not shown again", code)
		k.lost()
		return nil
	}
	p, err := start()
	if err != nil {
		k.logf("support: the notice was closed on the PC (exit code %d) and could not be shown again: %v", code, err)
		k.lost()
		return nil
	}
	k.cur = p
	k.logf("support: the notice was closed on the PC (exit code %d): shown again (%d of %d)", code, again+1, noticeAgain)
	return p
}
